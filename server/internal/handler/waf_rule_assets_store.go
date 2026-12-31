package handler

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/runtimefiles"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafexclusion"
)

const (
	wafRuleAssetsConfigDomain   = "waf_rule_assets"
	wafRuleAssetsSchemaVersion  = 1
	wafRuleAssetKindBase        = "base"
	wafRuleAssetKindCRSSetup    = "crs_setup"
	wafRuleAssetKindCRSAsset    = "crs_asset"
	wafRuleAssetKindBypassExtra = "bypass_extra_rule"

	// The exclusions of FP Tuner are a config domain of their own in the tables of the
	// rule assets. An import and Center replace the rule assets and leave them alone.
	wafExclusionsConfigDomain = "waf_exclusions"
	wafExclusionsAssetPath    = "waf-exclusions.json"
	wafExclusionsAssetKind    = "exclusions"
)

type wafRuleAssetVersion struct {
	Path     string
	Kind     string
	Raw      []byte
	ETag     string
	Disabled bool
}

func init() {
	waf.SetRuleAssetProvider(loadWAFRuleAssetsForWAF)
	waf.SetRuleExclusionProvider(loadWAFExclusionsForWAF)
}

func (s *wafEventStore) loadActiveWAFRuleAssets() ([]wafRuleAssetVersion, configVersionRecord, bool, error) {
	rec, found, err := s.loadActiveConfigVersion(wafRuleAssetsConfigDomain)
	if err != nil || !found {
		return nil, configVersionRecord{}, false, err
	}
	assets, err := s.loadWAFRuleAssetsVersion(rec.VersionID)
	if err != nil {
		return nil, configVersionRecord{}, false, err
	}
	return assets, rec, true, nil
}

func (s *wafEventStore) writeWAFRuleAssetsVersion(expectedETag string, assets []wafRuleAssetVersion, source string, actor string, reason string, restoredFromVersionID int64) (configVersionRecord, []wafRuleAssetVersion, error) {
	assets = normalizeWAFRuleAssets(assets)
	rec, err := s.writeConfigVersion(
		wafRuleAssetsConfigDomain,
		wafRuleAssetsSchemaVersion,
		expectedETag,
		source,
		actor,
		reason,
		wafRuleAssetsHash(assets),
		restoredFromVersionID,
		func(tx *sql.Tx, versionID int64) error {
			for i, asset := range assets {
				contentHash := configContentHash(string(asset.Raw))
				enabled := 1
				if asset.Disabled {
					enabled = 0
				}
				if _, err := s.txExec(tx, `INSERT INTO waf_rule_assets (version_id, position, asset_path, asset_kind, content_hash, size_bytes, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)`, versionID, i, asset.Path, asset.Kind, contentHash, len(asset.Raw), enabled); err != nil {
					return err
				}
				if _, err := s.txExec(tx, `INSERT INTO waf_rule_asset_contents (version_id, asset_path, raw_text, etag) VALUES (?, ?, ?, ?)`, versionID, asset.Path, string(asset.Raw), asset.ETag); err != nil {
					return err
				}
			}
			return nil
		},
	)
	if err != nil {
		return configVersionRecord{}, nil, err
	}
	return rec, assets, nil
}

func (s *wafEventStore) loadWAFRuleAssetsVersion(versionID int64) ([]wafRuleAssetVersion, error) {
	rows, err := s.query(
		`SELECT a.asset_path, a.asset_kind, c.raw_text, c.etag, a.enabled
		   FROM waf_rule_assets a
		   JOIN waf_rule_asset_contents c ON c.version_id = a.version_id AND c.asset_path = a.asset_path
		  WHERE a.version_id = ?
		  ORDER BY a.position`,
		versionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var assets []wafRuleAssetVersion
	for rows.Next() {
		var asset wafRuleAssetVersion
		var raw string
		var enabled int
		if err := rows.Scan(&asset.Path, &asset.Kind, &raw, &asset.ETag, &enabled); err != nil {
			return nil, err
		}
		asset.Raw = []byte(raw)
		asset.Disabled = enabled == 0
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return normalizeWAFRuleAssets(assets), nil
}

func loadRuntimeWAFRuleAssets(store *wafEventStore) ([]wafRuleAssetVersion, configVersionRecord, bool, error) {
	return store.loadActiveWAFRuleAssets()
}

func ImportWAFRuleAssetsStorage() error {
	store := getLogsStatsStore()
	if store == nil {
		return fmt.Errorf("db store is not initialized")
	}
	assets, err := collectWAFRuleAssetsFromFS()
	if err != nil {
		return err
	}
	if len(assets) == 0 {
		return nil
	}
	const reason = "waf rule assets seed import"
	for attempt := 0; ; attempt++ {
		// The import replaces every rule file, and v1.9.0 and earlier versions kept the
		// exclusions of FP Tuner in one.
		current, rec, _, err := store.loadActiveWAFRuleAssets()
		if err != nil {
			return fmt.Errorf("import waf rule assets: %w", err)
		}
		if _, err = store.moveExclusionsFromRuleFiles(current, configVersionSourceImport, "", reason); err != nil {
			err = fmt.Errorf("keep the exclusions of the rule files: %w", err)
		} else {
			_, _, err = store.writeWAFRuleAssetsVersion(rec.ETag, assets, configVersionSourceImport, "", reason, 0)
		}
		if errors.Is(err, errConfigVersionConflict) && attempt < 3 {
			continue // the running Gateway changed the rules or the exclusions in between
		}
		if err != nil {
			return fmt.Errorf("import waf rule assets: %w", err)
		}
		return nil
	}
}

func SyncRuleFilesStorage() error {
	store := getLogsStatsStore()
	if store == nil {
		return nil
	}
	_, _, _, err := loadRuntimeWAFRuleAssets(store)
	return err
}

func loadWAFRuleAssetsForWAF() (waf.RuleAssetBundle, bool, error) {
	store := getLogsStatsStore()
	if store == nil {
		return waf.RuleAssetBundle{}, false, errConfigDBStoreRequired
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil || !found {
		return waf.RuleAssetBundle{}, found, err
	}
	out := waf.RuleAssetBundle{
		ETag:   rec.ETag,
		Assets: make([]waf.RuleAsset, 0, len(assets)),
	}
	for _, asset := range assets {
		out.Assets = append(out.Assets, waf.RuleAsset{
			Path:     asset.Path,
			Kind:     asset.Kind,
			Raw:      append([]byte(nil), asset.Raw...),
			Disabled: asset.Disabled,
		})
	}
	return out, true, nil
}

func collectWAFRuleAssetsFromFS() ([]wafRuleAssetVersion, error) {
	var assets []wafRuleAssetVersion
	for _, path := range configuredRuleFiles() {
		if strings.TrimSpace(path) == "" {
			continue
		}
		asset, ok, err := readWAFRuleAssetFile(path, wafRuleAssetKindBase)
		if err != nil {
			return nil, err
		}
		if ok {
			assets = append(assets, asset)
		}
	}

	crsRoot := configuredCRSRoot()
	if crsRoot != "" {
		crsRootFS := wafRuleAssetSourcePath(crsRoot)
		if err := filepath.WalkDir(crsRootFS, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			logicalPath := path
			if rel, relErr := filepath.Rel(crsRootFS, path); relErr == nil {
				logicalPath = filepath.Join(crsRoot, rel)
			}
			asset, ok, err := readWAFRuleAssetFile(logicalPath, wafRuleAssetKindCRSAsset)
			if err != nil || !ok {
				return err
			}
			if normalizeWAFRuleAssetPath(logicalPath) == normalizeWAFRuleAssetPath(config.CRSSetupFile) {
				asset.Kind = wafRuleAssetKindCRSSetup
			}
			assets = append(assets, asset)
			return nil
		}); err != nil {
			if config.CRSEnable {
				return nil, fmt.Errorf("read CRS asset tree %s: %w", crsRootFS, err)
			}
		}
	}

	if strings.TrimSpace(config.CRSSetupFile) != "" {
		setup, ok, err := readWAFRuleAssetFile(config.CRSSetupFile, wafRuleAssetKindCRSSetup)
		if err != nil {
			if config.CRSEnable {
				return nil, err
			}
		} else if ok {
			assets = append(assets, setup)
		}
	}

	return normalizeWAFRuleAssets(assets), nil
}

func readWAFRuleAssetFile(path string, kind string) (wafRuleAssetVersion, bool, error) {
	kind = normalizeWAFRuleAssetKind(kind)
	normalized, err := normalizeWAFRuleAssetPathForKind(path, kind)
	if err != nil {
		return wafRuleAssetVersion{}, false, err
	}
	sourcePath := wafRuleAssetSourcePath(normalized)
	raw, hadFile, err := readFileMaybe(sourcePath)
	if err != nil {
		return wafRuleAssetVersion{}, false, fmt.Errorf("read waf rule asset %s: %w", sourcePath, err)
	}
	if !hadFile {
		if kind == wafRuleAssetKindBase || (kind == wafRuleAssetKindCRSSetup && config.CRSEnable) {
			return wafRuleAssetVersion{}, false, fmt.Errorf("waf rule asset not found: %s", sourcePath)
		}
		return wafRuleAssetVersion{}, false, nil
	}
	return wafRuleAssetVersion{
		Path: normalized,
		Kind: kind,
		Raw:  raw,
		ETag: bypassconf.ComputeETag(raw),
	}, true, nil
}

func wafRuleAssetSourcePath(logicalPath string) string {
	root := strings.TrimSpace(os.Getenv("WAF_RULE_ASSET_FS_ROOT"))
	if root == "" || filepath.IsAbs(logicalPath) {
		return logicalPath
	}
	return filepath.Join(root, filepath.FromSlash(normalizeWAFRuleAssetPath(logicalPath)))
}

func configuredCRSRoot() string {
	setup := strings.TrimSpace(config.CRSSetupFile)
	if setup != "" {
		dir := filepath.Dir(setup)
		if dir != "." && dir != "" {
			return filepath.Clean(dir)
		}
	}
	rulesDir := strings.TrimSpace(config.CRSRulesDir)
	if rulesDir == "" {
		return ""
	}
	parent := filepath.Dir(filepath.Clean(rulesDir))
	if parent == "." {
		return filepath.Clean(rulesDir)
	}
	return parent
}

func normalizeWAFRuleAssets(assets []wafRuleAssetVersion) []wafRuleAssetVersion {
	out := make([]wafRuleAssetVersion, 0, len(assets))
	byPath := make(map[string]int, len(assets))
	for _, asset := range assets {
		asset.Kind = normalizeWAFRuleAssetKind(asset.Kind)
		path, err := normalizeWAFRuleAssetPathForKind(asset.Path, asset.Kind)
		if err != nil {
			continue
		}
		asset.Path = path
		if asset.Kind != wafRuleAssetKindBase {
			asset.Disabled = false
		}
		if strings.TrimSpace(asset.ETag) == "" {
			asset.ETag = bypassconf.ComputeETag(asset.Raw)
		}
		if idx, ok := byPath[path]; ok {
			out[idx] = asset
			continue
		}
		byPath[path] = len(out)
		out = append(out, asset)
	}
	return out
}

func wafRuleAssetMap(assets []wafRuleAssetVersion) map[string]wafRuleAssetVersion {
	out := make(map[string]wafRuleAssetVersion, len(assets))
	for _, asset := range normalizeWAFRuleAssets(assets) {
		out[asset.Path] = asset
	}
	return out
}

func wafRuleAssetsHash(assets []wafRuleAssetVersion) string {
	assets = normalizeWAFRuleAssets(assets)
	var b strings.Builder
	for _, asset := range assets {
		b.WriteString(asset.Kind)
		b.WriteByte('\t')
		b.WriteString(asset.Path)
		b.WriteByte('\t')
		b.WriteString(configContentHash(string(asset.Raw)))
		b.WriteByte('\t')
		if asset.Disabled {
			b.WriteByte('0')
		} else {
			b.WriteByte('1')
		}
		b.WriteByte('\n')
	}
	return configContentHash(b.String())
}

func normalizeWAFRuleAssetPathStrict(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("waf rule asset path is empty")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("waf rule asset path contains NUL")
	}
	clean := filepath.ToSlash(filepath.Clean(raw))
	if clean == "." || clean == "" {
		return "", fmt.Errorf("waf rule asset path is empty")
	}
	if len(clean) > 512 {
		return "", fmt.Errorf("waf rule asset path is too long")
	}
	return clean, nil
}

func normalizeWAFRuleAssetPath(raw string) string {
	out, err := normalizeWAFRuleAssetPathStrict(raw)
	if err != nil {
		return ""
	}
	return out
}

func normalizeWAFRuleAssetPathForKind(raw string, kind string) (string, error) {
	kind = normalizeWAFRuleAssetKind(kind)
	switch kind {
	case wafRuleAssetKindBase:
		path, err := normalizeWAFRuleAssetPathStrict(raw)
		if err != nil {
			return "", err
		}
		return config.NormalizeBaseRuleAssetPath(path), nil
	case wafRuleAssetKindBypassExtra:
		name, ok, err := managedOverrideRuleRefName(raw)
		if err != nil {
			return "", err
		}
		if !ok {
			_, target, targetErr := managedOverrideRuleTarget(raw)
			if targetErr != nil {
				return "", targetErr
			}
			return filepath.ToSlash(target), nil
		}
		return filepath.ToSlash(managedOverrideRulePath(name)), nil
	default:
		return normalizeWAFRuleAssetPathStrict(raw)
	}
}

func normalizeWAFRuleAssetKind(kind string) string {
	switch strings.TrimSpace(kind) {
	case "":
		return wafRuleAssetKindBase
	case wafRuleAssetKindBase:
		return wafRuleAssetKindBase
	case wafRuleAssetKindCRSSetup:
		return wafRuleAssetKindCRSSetup
	case wafRuleAssetKindBypassExtra:
		return wafRuleAssetKindBypassExtra
	default:
		return wafRuleAssetKindCRSAsset
	}
}

func wafRuleAssetKindOrder(kind string) int {
	switch kind {
	case wafRuleAssetKindBase:
		return 0
	case wafRuleAssetKindCRSSetup:
		return 1
	default:
		return 2
	}
}

func normalizeEditableWAFRuleAssetKind(kind string) (string, error) {
	switch strings.TrimSpace(kind) {
	case "", wafRuleAssetKindBase:
		return wafRuleAssetKindBase, nil
	case wafRuleAssetKindBypassExtra:
		return wafRuleAssetKindBypassExtra, nil
	default:
		return "", fmt.Errorf("unsupported editable rule asset kind: %s", kind)
	}
}

func editableWAFRuleAssets(assets []wafRuleAssetVersion) []wafRuleAssetVersion {
	assets = normalizeWAFRuleAssets(assets)
	out := make([]wafRuleAssetVersion, 0, len(assets))
	for _, asset := range assets {
		if asset.Kind != wafRuleAssetKindBase && asset.Kind != wafRuleAssetKindBypassExtra {
			continue
		}
		out = append(out, asset)
	}
	return out
}

func baseWAFRuleAssets(assets []wafRuleAssetVersion) []wafRuleAssetVersion {
	assets = normalizeWAFRuleAssets(assets)
	out := make([]wafRuleAssetVersion, 0, len(assets))
	for _, asset := range assets {
		if asset.Kind != wafRuleAssetKindBase {
			continue
		}
		out = append(out, asset)
	}
	return out
}

func wafRuleAssetByPath(assets []wafRuleAssetVersion, path string) (wafRuleAssetVersion, bool) {
	for _, asset := range normalizeWAFRuleAssets(assets) {
		if asset.Path == path {
			return asset, true
		}
	}
	return wafRuleAssetVersion{}, false
}

func writeWAFRuleAssetUpdateForKind(target string, kind string, raw []byte, expectedDomainETag string, actor string, reason string) (configVersionRecord, wafRuleAssetVersion, error) {
	return writeWAFRuleAssetUpdateForKindEnabled(target, kind, raw, nil, expectedDomainETag, actor, reason)
}

func writeWAFRuleAssetUpdateForKindEnabled(target string, kind string, raw []byte, enabled *bool, expectedDomainETag string, actor string, reason string) (configVersionRecord, wafRuleAssetVersion, error) {
	store := getLogsStatsStore()
	if store == nil {
		return configVersionRecord{}, wafRuleAssetVersion{}, errConfigDBStoreRequired
	}
	targetKind, err := normalizeEditableWAFRuleAssetKind(kind)
	if err != nil {
		return configVersionRecord{}, wafRuleAssetVersion{}, err
	}
	targetPath, err := normalizeWAFRuleAssetPathForKind(target, targetKind)
	if err != nil {
		return configVersionRecord{}, wafRuleAssetVersion{}, err
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return configVersionRecord{}, wafRuleAssetVersion{}, err
	}
	if !found {
		return configVersionRecord{}, wafRuleAssetVersion{}, fmt.Errorf("active waf rule assets missing in db; run make crs-install before editing rule assets")
	}
	if found && strings.TrimSpace(expectedDomainETag) == "" {
		expectedDomainETag = rec.ETag
	}
	next := normalizeWAFRuleAssets(assets)
	current := wafRuleAssetVersion{
		Path:     targetPath,
		Kind:     targetKind,
		Raw:      append([]byte(nil), raw...),
		ETag:     bypassconf.ComputeETag(raw),
		Disabled: targetKind == wafRuleAssetKindBase,
	}
	if targetKind == wafRuleAssetKindBase && enabled != nil {
		current.Disabled = !*enabled
	}
	replaced := false
	for i := range next {
		if next[i].Path != targetPath {
			continue
		}
		current.Kind = targetKind
		current.Disabled = next[i].Disabled
		if targetKind == wafRuleAssetKindBase && enabled != nil {
			current.Disabled = !*enabled
		}
		next[i] = current
		replaced = true
		break
	}
	if !replaced {
		next = append(next, current)
	}
	nextRec, nextAssets, err := store.writeWAFRuleAssetsVersion(expectedDomainETag, next, configVersionSourceApply, actor, reason, 0)
	if err != nil {
		return configVersionRecord{}, wafRuleAssetVersion{}, err
	}
	asset, _ := wafRuleAssetByPath(nextAssets, targetPath)
	return nextRec, asset, nil
}

func writeWAFRuleAssetUpdate(target string, raw []byte, expectedDomainETag string, actor string, reason string) (configVersionRecord, wafRuleAssetVersion, error) {
	return writeWAFRuleAssetUpdateForKind(target, wafRuleAssetKindBase, raw, expectedDomainETag, actor, reason)
}

func deleteWAFRuleAssetForKind(target string, kind string, expectedDomainETag string, actor string, reason string) (configVersionRecord, error) {
	store := getLogsStatsStore()
	if store == nil {
		return configVersionRecord{}, errConfigDBStoreRequired
	}
	targetKind, err := normalizeEditableWAFRuleAssetKind(kind)
	if err != nil {
		return configVersionRecord{}, err
	}
	targetPath, err := normalizeWAFRuleAssetPathForKind(target, targetKind)
	if err != nil {
		return configVersionRecord{}, err
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return configVersionRecord{}, err
	}
	if !found {
		return configVersionRecord{}, fmt.Errorf("active waf rule assets missing in db; run make crs-install before editing rule assets")
	}
	if strings.TrimSpace(expectedDomainETag) == "" {
		expectedDomainETag = rec.ETag
	}
	next := normalizeWAFRuleAssets(assets)
	filtered := next[:0]
	deleted := false
	baseCount := 0
	for _, asset := range next {
		if asset.Kind == wafRuleAssetKindBase && asset.Path != targetPath {
			baseCount++
		}
		if asset.Path == targetPath {
			deleted = true
			continue
		}
		filtered = append(filtered, asset)
	}
	if !deleted {
		return configVersionRecord{}, fmt.Errorf("waf rule asset not found in active DB generation: %s", targetPath)
	}
	if targetKind == wafRuleAssetKindBase && baseCount == 0 {
		return configVersionRecord{}, fmt.Errorf("at least one base rule asset is required")
	}
	rec, _, err = store.writeWAFRuleAssetsVersion(expectedDomainETag, filtered, configVersionSourceApply, actor, reason, 0)
	if err != nil {
		return configVersionRecord{}, err
	}
	return rec, nil
}

func reorderBaseWAFRuleAssets(order []wafRuleAssetVersion, expectedDomainETag string, actor string, reason string) (configVersionRecord, []wafRuleAssetVersion, error) {
	store := getLogsStatsStore()
	if store == nil {
		return configVersionRecord{}, nil, errConfigDBStoreRequired
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return configVersionRecord{}, nil, err
	}
	if !found {
		return configVersionRecord{}, nil, fmt.Errorf("active waf rule assets missing in db; run make crs-install before editing rule assets")
	}
	normalized := normalizeWAFRuleAssets(assets)
	baseAssets := baseWAFRuleAssets(normalized)
	if len(order) != len(baseAssets) {
		return configVersionRecord{}, nil, fmt.Errorf("rule asset order must include every base WAF rule asset")
	}
	byPath := make(map[string]wafRuleAssetVersion, len(baseAssets))
	for _, asset := range baseAssets {
		byPath[asset.Path] = asset
	}
	seen := make(map[string]struct{}, len(order))
	orderedBase := make([]wafRuleAssetVersion, 0, len(order))
	for _, item := range order {
		kind, err := normalizeEditableWAFRuleAssetKind(item.Kind)
		if err != nil {
			return configVersionRecord{}, nil, err
		}
		if kind != wafRuleAssetKindBase {
			return configVersionRecord{}, nil, fmt.Errorf("rule asset order supports base WAF rule assets only")
		}
		path, err := normalizeWAFRuleAssetPathForKind(item.Path, kind)
		if err != nil {
			return configVersionRecord{}, nil, err
		}
		asset, ok := byPath[path]
		if !ok {
			return configVersionRecord{}, nil, fmt.Errorf("base WAF rule asset does not exist: %s", item.Path)
		}
		if _, ok := seen[path]; ok {
			return configVersionRecord{}, nil, fmt.Errorf("duplicate base WAF rule asset in order: %s", item.Path)
		}
		seen[path] = struct{}{}
		orderedBase = append(orderedBase, asset)
	}
	next := make([]wafRuleAssetVersion, 0, len(normalized))
	next = append(next, orderedBase...)
	for _, asset := range normalized {
		if asset.Kind == wafRuleAssetKindBase {
			continue
		}
		next = append(next, asset)
	}
	if strings.TrimSpace(expectedDomainETag) == "" {
		expectedDomainETag = rec.ETag
	}
	nextRec, nextAssets, err := store.writeWAFRuleAssetsVersion(expectedDomainETag, next, configVersionSourceApply, actor, reason, 0)
	if err != nil {
		return configVersionRecord{}, nil, err
	}
	return nextRec, editableWAFRuleAssets(nextAssets), nil
}

func loadEditableWAFRuleAssetForKind(target string, kind string) ([]byte, string, string, bool, bool, error) {
	targetKind, err := normalizeEditableWAFRuleAssetKind(kind)
	if err != nil {
		return nil, "", "", false, false, err
	}
	targetPath, err := normalizeWAFRuleAssetPathForKind(target, targetKind)
	if err != nil {
		return nil, "", "", false, false, err
	}
	store := getLogsStatsStore()
	if store == nil {
		return nil, "", "", false, false, errConfigDBStoreRequired
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return nil, "", "", false, false, err
	}
	if found {
		if asset, ok := wafRuleAssetByPath(assets, targetPath); ok && asset.Kind == targetKind {
			etag := strings.TrimSpace(asset.ETag)
			if etag == "" {
				etag = bypassconf.ComputeETag(asset.Raw)
			}
			return append([]byte(nil), asset.Raw...), etag, rec.ETag, !asset.Disabled, true, nil
		}
	}
	return nil, "", "", false, false, fmt.Errorf("waf rule asset not found in active DB generation: %s", targetPath)
}

func loadEditableWAFRuleAsset(target string) ([]byte, string, string, bool, error) {
	raw, etag, domainETag, _, found, err := loadEditableWAFRuleAssetForKind(target, wafRuleAssetKindBase)
	return raw, etag, domainETag, found, err
}

func wafRuleAssetExistsForKind(target string, kind string) (string, bool, error) {
	targetKind, err := normalizeEditableWAFRuleAssetKind(kind)
	if err != nil {
		return "", false, err
	}
	targetPath, err := normalizeWAFRuleAssetPathForKind(target, targetKind)
	if err != nil {
		return "", false, err
	}
	store := getLogsStatsStore()
	if store == nil {
		return targetPath, false, errConfigDBStoreRequired
	}
	assets, _, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return targetPath, false, err
	}
	if !found {
		return targetPath, false, fmt.Errorf("active waf rule assets missing in db; run make crs-install before editing rule assets")
	}
	asset, ok := wafRuleAssetByPath(assets, targetPath)
	return targetPath, ok && asset.Kind == targetKind, nil
}

func loadBypassExtraRuleAssetForWAF(rule string) (waf.OverrideRuleSource, bool, error) {
	name, ok, err := managedOverrideRuleRefName(rule)
	if err != nil || !ok {
		return waf.OverrideRuleSource{}, false, err
	}
	target := managedOverrideRulePath(name)
	raw, etag, _, _, _, err := loadEditableWAFRuleAssetForKind(target, wafRuleAssetKindBypassExtra)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return waf.OverrideRuleSource{}, false, nil
		}
		return waf.OverrideRuleSource{}, false, err
	}
	return waf.OverrideRuleSource{
		Raw:  raw,
		ETag: etag,
		Name: name,
	}, true, nil
}

// migrateManagedOverrideRulesToWAFRuleAssets moves the legacy override rules
// of v1.0.x databases into waf_rule_assets once. Only names missing there are
// added: an existing snippet is the operator's current one and is not
// overwritten. The legacy domain is then closed with an empty version, so
// later starts, imports and syncs do not copy the old text again (legacy
// records are not read after the migration). When the process stops between
// the two writes, the next run repeats the same steps.
func migrateManagedOverrideRulesToWAFRuleAssets(store *wafEventStore, rules []managedOverrideRuleVersion, legacy configVersionRecord) error {
	if len(rules) == 0 {
		return nil
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("active waf rule assets missing in db; run make crs-install before migrating override rules")
	}
	next := normalizeWAFRuleAssets(assets)
	byPath := make(map[string]int, len(next))
	for i, asset := range next {
		byPath[asset.Path] = i
	}
	changed := false
	for _, rule := range normalizeManagedOverrideRules(rules) {
		target := managedOverrideRulePath(rule.Name)
		path, err := normalizeWAFRuleAssetPathForKind(target, wafRuleAssetKindBypassExtra)
		if err != nil {
			return err
		}
		if _, ok := byPath[path]; ok {
			continue
		}
		asset := wafRuleAssetVersion{
			Path: path,
			Kind: wafRuleAssetKindBypassExtra,
			Raw:  append([]byte(nil), rule.Raw...),
			ETag: strings.TrimSpace(rule.ETag),
		}
		if asset.ETag == "" {
			asset.ETag = bypassconf.ComputeETag(asset.Raw)
		}
		byPath[path] = len(next)
		next = append(next, asset)
		changed = true
	}
	if changed {
		if _, _, err := store.writeWAFRuleAssetsVersion(rec.ETag, next, configVersionSourceApply, "", "migrate override rules to waf rule assets", 0); err != nil {
			return err
		}
	}
	_, _, err = store.writeManagedOverrideRulesVersion(legacy.ETag, nil, configVersionSourceApply, "", "close legacy override rules after migration to waf rule assets", 0)
	return err
}

func wafRuleAssetSavedAt(rec configVersionRecord, path string) string {
	if rec.VersionID > 0 {
		return configVersionSavedAt(rec)
	}
	return runtimefiles.FileSavedAt(path)
}

func wafRuleAssetsStatus() (int, string) {
	store := getLogsStatsStore()
	if store == nil {
		return 0, ""
	}
	assets, rec, found, err := loadRuntimeWAFRuleAssets(store)
	if err != nil || !found {
		return 0, ""
	}
	return len(assets), rec.ETag
}

// wafExclusionState is the active list of exclusions. ETag is empty while none has ever
// been stored.
type wafExclusionState struct {
	Document  wafexclusion.Document
	ETag      string
	SavedAt   string
	versionID int64
}

// errWAFExclusionsReload is the error of a change that the WAF did not load. The previous
// list is active again.
var errWAFExclusionsReload = errors.New("reload failed and rollback applied")

func (s *wafEventStore) loadWAFExclusions() (wafExclusionState, error) {
	if s == nil {
		return wafExclusionState{}, errConfigDBStoreRequired
	}
	state := wafExclusionState{Document: wafexclusion.NewDocument()}
	rec, found, err := s.loadActiveConfigVersion(wafExclusionsConfigDomain)
	if err != nil {
		return state, fmt.Errorf("config domain %s: %w", wafExclusionsConfigDomain, err)
	}
	if !found {
		return state, nil
	}
	state.ETag, state.SavedAt, state.versionID = rec.ETag, configVersionSavedAt(rec), rec.VersionID
	var raw string
	row := s.queryRow(`SELECT raw_text FROM waf_rule_asset_contents WHERE version_id = ? AND asset_path = ?`, rec.VersionID, wafExclusionsAssetPath)
	if err := row.Scan(&raw); err != nil {
		return state, fmt.Errorf("config domain %s: %w", wafExclusionsConfigDomain, err)
	}
	doc, err := wafexclusion.ParseDocument([]byte(raw))
	if err != nil {
		return state, fmt.Errorf("config domain %s: %w", wafExclusionsConfigDomain, err)
	}
	state.Document = doc
	return state, nil
}

func (s *wafEventStore) writeWAFExclusions(current wafExclusionState, next wafexclusion.Document, source, actor, reason string, restoredFromVersionID int64) (wafExclusionState, error) {
	raw, err := next.Marshal()
	if err != nil {
		return current, err
	}
	contentHash := configContentHash(string(raw))
	rec, err := s.writeConfigVersion(
		wafExclusionsConfigDomain,
		wafexclusion.SchemaVersion,
		current.ETag,
		source,
		actor,
		reason,
		contentHash,
		restoredFromVersionID,
		func(tx *sql.Tx, versionID int64) error {
			if current.ETag == "" {
				// writeConfigVersion compares no empty ETag, and another process can
				// have stored the first list since.
				var parent int64
				if err := tx.QueryRow(s.bindSQL(`SELECT COALESCE(parent_version_id, 0) FROM config_versions WHERE version_id = ?`), versionID).Scan(&parent); err != nil {
					return err
				}
				if parent != 0 {
					return errConfigVersionConflict
				}
			}
			if _, err := s.txExec(tx, `INSERT INTO waf_rule_assets (version_id, position, asset_path, asset_kind, content_hash, size_bytes, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)`, versionID, 0, wafExclusionsAssetPath, wafExclusionsAssetKind, contentHash, len(raw), 1); err != nil {
				return err
			}
			_, err := s.txExec(tx, `INSERT INTO waf_rule_asset_contents (version_id, asset_path, raw_text, etag) VALUES (?, ?, ?, ?)`, versionID, wafExclusionsAssetPath, string(raw), bypassconf.ComputeETag(raw))
			return err
		},
	)
	if err != nil {
		return current, err
	}
	return wafExclusionState{Document: next, ETag: rec.ETag, SavedAt: configVersionSavedAt(rec), versionID: rec.VersionID}, nil
}

// saveWAFExclusions stores the list and loads it into the WAF. The caller has checked
// that the WAF accepts it.
func (s *wafEventStore) saveWAFExclusions(current wafExclusionState, next wafexclusion.Document, source, actor, reason string) (wafExclusionState, error) {
	saved, err := s.writeWAFExclusions(current, next, source, actor, reason, 0)
	if err != nil {
		return current, err
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		restored, restoreErr := s.restoreWAFExclusions(saved, current, actor, reason+": rollback after reload failure")
		_ = waf.ReloadBaseWAF()
		if restoreErr != nil {
			return saved, fmt.Errorf("reload failed: %w; rollback failed: %v", err, restoreErr)
		}
		return restored, fmt.Errorf("%w: %v", errWAFExclusionsReload, err)
	}
	return saved, nil
}

// restoreWAFExclusions makes a previous list the active one. The IDs of the later list are
// not given again: an ID in the log means one exclusion.
func (s *wafEventStore) restoreWAFExclusions(current, previous wafExclusionState, actor, reason string) (wafExclusionState, error) {
	doc := previous.Document
	doc.NextID = current.Document.NextID
	return s.writeWAFExclusions(current, doc, configVersionSourceRollback, actor, reason, previous.versionID)
}

func wafExclusionRules(doc wafexclusion.Document) waf.RuleExclusions {
	first, last := doc.Directives()
	return waf.RuleExclusions{First: first, Last: last}
}

func loadWAFExclusionsForWAF() (waf.RuleExclusions, error) {
	store := getLogsStatsStore()
	if store == nil {
		return waf.RuleExclusions{}, nil
	}
	state, err := store.loadWAFExclusions()
	if errors.Is(err, wafexclusion.ErrUnknownSchema) {
		// The WAF is stricter without them. An exclusion with a condition that this
		// version does not know would be too wide.
		log.Printf("[WAF][WARN] no exclusion is loaded: %v", err)
		return waf.RuleExclusions{}, nil
	}
	if err != nil {
		return waf.RuleExclusions{}, err
	}
	return wafExclusionRules(state.Document), nil
}

func respondWAFExclusionError(c *gin.Context, store *wafEventStore, err error) {
	switch {
	case errors.Is(err, errConfigVersionConflict):
		current, _ := store.loadWAFExclusions()
		c.JSON(http.StatusConflict, gin.H{"error": "conflict", "currentETag": current.ETag})
	case errors.Is(err, wafexclusion.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

type ruleFileExclusion struct {
	File string `json:"file"`
	wafexclusion.Exclusion
}

type ruleFileExclusions struct {
	Exclusions []ruleFileExclusion
	Rest       []wafRuleAssetVersion
	Warnings   []string
}

// findExclusionsInRuleFiles takes the exclusions out of the base rule files that are in
// effect. One in a disabled file has no effect and stays.
func findExclusionsInRuleFiles(assets []wafRuleAssetVersion) ruleFileExclusions {
	found := ruleFileExclusions{Rest: make([]wafRuleAssetVersion, 0, len(assets))}
	for _, asset := range assets {
		if asset.Kind == wafRuleAssetKindBase && !asset.Disabled {
			result := wafexclusion.FromRuleFile(asset.Raw)
			for _, exclusion := range result.Exclusions {
				found.Exclusions = append(found.Exclusions, ruleFileExclusion{File: asset.Path, Exclusion: exclusion})
			}
			for _, warning := range result.Warnings {
				found.Warnings = append(found.Warnings, asset.Path+", "+warning.String())
			}
			if len(result.Exclusions) > 0 {
				asset.Raw, asset.ETag = result.Rest, bypassconf.ComputeETag(result.Rest)
			}
		}
		found.Rest = append(found.Rest, asset)
	}
	return found
}

type movedExclusions struct {
	Count    int
	Previous wafExclusionState
	Current  wafExclusionState
	Rest     []wafRuleAssetVersion
}

// moveExclusionsFromRuleFiles adds the exclusions of the rule files to the list. The
// caller writes the rule files without them. A stop in between leaves both, which has the
// same effect as one, and the next run removes the text.
func (s *wafEventStore) moveExclusionsFromRuleFiles(assets []wafRuleAssetVersion, source, actor, reason string) (movedExclusions, error) {
	found := findExclusionsInRuleFiles(assets)
	for _, warning := range found.Warnings {
		log.Printf("[WAF][WARN] an exclusion of a rule file cannot be moved to the list of FP Tuner: %s", warning)
	}
	moved := movedExclusions{Count: len(found.Exclusions), Rest: found.Rest}
	if moved.Count == 0 {
		return moved, nil
	}
	var err error
	if moved.Previous, err = s.loadWAFExclusions(); err != nil {
		return moved, err
	}
	next, now := moved.Previous.Document, time.Now().UTC()
	known := 0
	for _, exclusion := range found.Exclusions {
		// An exclusion that is in the list stays as it is there. The text in the file has
		// no expiry and would bring one back that has expired.
		if next.HasSameEffect(exclusion.Exclusion) {
			known++
			continue
		}
		if next, _, _, err = next.Add(exclusion.Exclusion, now); err != nil {
			return moved, fmt.Errorf("%s: %w", exclusion.File, err)
		}
	}
	moved.Current = moved.Previous
	if next.NextID != moved.Previous.Document.NextID {
		if moved.Current, err = s.writeWAFExclusions(moved.Previous, next, source, actor, reason, 0); err != nil {
			return moved, err
		}
	}
	log.Printf("[WAF] took %d exclusions out of the rule files; the list of FP Tuner had %d of them already", moved.Count, known)
	return moved, nil
}

func (s *wafEventStore) writeRuleFilesWithoutExclusions(before []wafRuleAssetVersion, rec configVersionRecord, moved movedExclusions, actor, reason string) error {
	written, _, err := s.writeWAFRuleAssetsVersion(rec.ETag, moved.Rest, configVersionSourceApply, actor, reason, 0)
	if err != nil {
		return err
	}
	if err := waf.ReloadBaseWAF(); err != nil {
		const rollback = ": rollback after reload failure"
		_, _, restoreErr := s.writeWAFRuleAssetsVersion(written.ETag, before, configVersionSourceRollback, actor, reason+rollback, rec.VersionID)
		if restoreErr == nil && moved.Current.ETag != moved.Previous.ETag {
			_, restoreErr = s.restoreWAFExclusions(moved.Current, moved.Previous, actor, reason+rollback)
		}
		_ = waf.ReloadBaseWAF()
		if restoreErr != nil {
			return fmt.Errorf("reload failed: %w; rollback failed: %v", err, restoreErr)
		}
		return fmt.Errorf("%w: %v", errWAFExclusionsReload, err)
	}
	return nil
}

// centerManagesWAFExclusions reports whether a change to an exclusion of Center would be
// undone with the next status.
func centerManagesWAFExclusions() bool {
	if !config.EdgeEnabled || !config.EdgeDeviceAuthEnabled {
		return false
	}
	identity, found, err := loadEdgeDeviceIdentity(getLogsStatsStore())
	return err != nil || found && identity.EnrollmentStatus == edgeEnrollmentStatusApproved
}
