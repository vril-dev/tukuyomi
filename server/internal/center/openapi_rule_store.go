package center

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/openapirules"

	"go.yaml.in/yaml/v4"
)

// OpenAPI rule sets turn an OpenAPI description into allow rules that ride
// on the WAF rule distribution. The rules are generated here; a gateway only
// receives the rule file and the body schemas inside its WAF rule bundle.

var (
	// Assignment and deployment records are written in separate transactions.
	openAPIRuleSetDeploymentMu sync.Mutex

	ErrOpenAPIRuleSetNotFound       = errors.New("openapi rule set not found")
	ErrOpenAPIRuleSetExists         = errors.New("openapi rule set already exists")
	ErrOpenAPIRuleSetInvalid        = errors.New("invalid openapi rule set request")
	ErrOpenAPIRuleSetDeployed       = errors.New("openapi rule set is deployed to devices")
	ErrOpenAPIRuleSetNoCurrentRules = errors.New("the device's current WAF rule bundle is not in Center yet")
	ErrOpenAPIRuleSetIDRangeInUse   = errors.New("another OpenAPI rule set on the device uses the same rule IDs")
	ErrOpenAPIRuleSetRequestPending = errors.New("the device has a WAF rule request that it has not applied yet")
	ErrOpenAPIRuleSetChanged        = errors.New("the OpenAPI rule set was changed at the same time")
)

// OpenAPIRuleSetInputError carries a message about the uploaded description
// or the overrides that the operator has to fix.
type OpenAPIRuleSetInputError struct {
	Err error
}

func (e *OpenAPIRuleSetInputError) Error() string { return e.Err.Error() }
func (e *OpenAPIRuleSetInputError) Unwrap() error { return e.Err }

const (
	openAPIRuleAssetRoot      = "rules/tukuyomi-openapi"
	openAPIRuleCRSAnchorFile  = "REQUEST-901-INITIALIZATION.conf"
	openAPIRuleKindCRSAsset   = "crs_asset"
	openAPIRuleKindBase       = "base"
	maxOpenAPIRuleSetRevision = 200
)

// Revision change kinds.
const (
	OpenAPIRuleChangeImport    = "import"
	OpenAPIRuleChangeOverrides = "overrides"
	OpenAPIRuleChangeMode      = "mode"
)

type OpenAPIRuleSetRecord struct {
	RuleSetID         int64                      `json:"rule_set_id"`
	Name              string                     `json:"name"`
	CurrentRevisionID int64                      `json:"current_revision_id"`
	Mode              string                     `json:"mode"`
	RuleCount         int                        `json:"rule_count"`
	WarningCount      int                        `json:"warning_count"`
	SourceTitle       string                     `json:"source_title"`
	SourceVersion     string                     `json:"source_version"`
	SourceSHA256      string                     `json:"source_sha256"`
	CreatedBy         string                     `json:"created_by"`
	CreatedAtUnix     int64                      `json:"created_at_unix"`
	UpdatedAtUnix     int64                      `json:"updated_at_unix"`
	Deployments       []OpenAPIRuleSetDeployment `json:"deployments"`
}

type OpenAPIRuleSetFile struct {
	Path      string `json:"path"`
	SizeBytes int    `json:"size_bytes"`
	Body      string `json:"body,omitempty"`
}

type OpenAPIRuleSetRevision struct {
	RevisionID       int64                  `json:"revision_id"`
	RuleSetID        int64                  `json:"rule_set_id"`
	ChangeKind       string                 `json:"change_kind"`
	SourceSHA256     string                 `json:"source_sha256"`
	MainFile         string                 `json:"main_file"`
	SourceFiles      []OpenAPIRuleSetFile   `json:"source_files"`
	OverridesYAML    string                 `json:"overrides_yaml"`
	Mode             string                 `json:"mode"`
	GeneratorVersion string                 `json:"generator_version"`
	IRYAML           string                 `json:"ir_yaml"`
	Conf             string                 `json:"conf"`
	Schemas          []OpenAPIRuleSetFile   `json:"schemas"`
	LockYAML         string                 `json:"lock_yaml"`
	Warnings         []openapirules.Warning `json:"warnings"`
	RuleCount        int                    `json:"rule_count"`
	CreatedBy        string                 `json:"created_by"`
	CreatedAtUnix    int64                  `json:"created_at_unix"`
}

type OpenAPIRuleSetRevisionSummary struct {
	RevisionID    int64  `json:"revision_id"`
	ChangeKind    string `json:"change_kind"`
	SourceSHA256  string `json:"source_sha256"`
	Mode          string `json:"mode"`
	RuleCount     int    `json:"rule_count"`
	WarningCount  int    `json:"warning_count"`
	CreatedBy     string `json:"created_by"`
	CreatedAtUnix int64  `json:"created_at_unix"`
}

// Deployment states, read from what the device reports.
const (
	OpenAPIDeploymentApplied  = "applied"
	OpenAPIDeploymentPending  = "pending"
	OpenAPIDeploymentFailed   = "failed"
	OpenAPIDeploymentReplaced = "replaced"
)

type OpenAPIRuleSetDeployment struct {
	RuleSetID      int64  `json:"rule_set_id"`
	DeviceID       string `json:"device_id"`
	RevisionID     int64  `json:"revision_id"`
	BundleRevision string `json:"bundle_revision"`
	Mode           string `json:"mode"`
	DeployedBy     string `json:"deployed_by"`
	DeployedAtUnix int64  `json:"deployed_at_unix"`
	// State is applied when the device runs the deployed bundle, pending
	// while the WAF rule request waits, failed when the device could not
	// apply it, and replaced when the device runs other rules since.
	State      string `json:"state"`
	ApplyError string `json:"apply_error,omitempty"`
}

type OpenAPIRuleSetDetail struct {
	RuleSet   OpenAPIRuleSetRecord            `json:"rule_set"`
	Revision  OpenAPIRuleSetRevision          `json:"revision"`
	Previous  *OpenAPIRuleSetRevisionSummary  `json:"previous,omitempty"`
	ConfDiff  string                          `json:"conf_diff"`
	Revisions []OpenAPIRuleSetRevisionSummary `json:"revisions"`
}

type OpenAPIRuleSetImport struct {
	Name           string
	Files          []openapirules.File
	MainFile       string
	Actor          string
	ImportedAtUnix int64
}

type OpenAPIRuleSetDeploy struct {
	RuleSetID      int64
	RevisionID     int64
	DeviceID       string
	Reason         string
	Actor          string
	DeployedAtUnix int64
}

type OpenAPIRuleSetDeployResult struct {
	Bundle     WAFRuleBundleRecord       `json:"bundle"`
	Assignment *WAFRuleAssignmentRecord  `json:"assignment,omitempty"`
	Deployment *OpenAPIRuleSetDeployment `json:"deployment,omitempty"`
	ConfPath   string                    `json:"conf_path"`
	ConfKind   string                    `json:"conf_kind"`
}

type storedSourceFile struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

func openAPIRuleAssetDir(name string) string {
	return openAPIRuleAssetRoot + "/" + name
}

func normalizeOpenAPIRuleSetName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if err := openapirules.ValidateRuleSetName(name); err != nil {
		return "", &OpenAPIRuleSetInputError{Err: err}
	}
	return name, nil
}

func generateOpenAPIRules(name string, files []openapirules.File, mainFile, overrides, lock string) (*openapirules.Output, error) {
	out, err := openapirules.Generate(openapirules.Input{
		Files:     files,
		Main:      mainFile,
		Overrides: []byte(overrides),
		Lock:      []byte(lock),
		Options:   openapirules.Options{AssetDir: openAPIRuleAssetDir(name)},
	})
	if err != nil {
		return nil, &OpenAPIRuleSetInputError{Err: err}
	}
	return out, nil
}

// ImportOpenAPIRuleSet stores a description under name. A new name creates a
// rule set; an existing name adds a revision that keeps the rule set's
// overrides and lock, so unchanged checks keep their rule IDs.
func ImportOpenAPIRuleSet(ctx context.Context, in OpenAPIRuleSetImport) (OpenAPIRuleSetDetail, error) {
	name, err := normalizeOpenAPIRuleSetName(in.Name)
	if err != nil {
		return OpenAPIRuleSetDetail{}, err
	}
	if in.ImportedAtUnix <= 0 {
		in.ImportedAtUnix = time.Now().UTC().Unix()
	}
	in.Actor = clampString(in.Actor, 128)
	var ruleSetID int64
	err = withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		overrides, lock := "", ""
		var baseRevisionID int64
		id, found, err := findOpenAPIRuleSetByNameTx(ctx, tx, driver, name)
		if err != nil {
			return err
		}
		if found {
			current, err := loadOpenAPIRuleSetCurrentRevisionTx(ctx, tx, driver, id)
			if err != nil {
				return err
			}
			overrides, lock = current.OverridesYAML, current.LockYAML
			baseRevisionID = current.RevisionID
		}
		out, err := generateOpenAPIRules(name, in.Files, in.MainFile, overrides, lock)
		if err != nil {
			return err
		}
		if !found {
			id, err = insertOpenAPIRuleSetTx(ctx, tx, driver, name, in.Actor, in.ImportedAtUnix)
			if err != nil {
				if isUniqueConstraintError(err) {
					return ErrOpenAPIRuleSetExists
				}
				return err
			}
		}
		if err := insertOpenAPIRuleSetRevisionTx(ctx, tx, driver, id, baseRevisionID, OpenAPIRuleChangeImport, in.Files, out.Main, overrides, out, in.Actor, in.ImportedAtUnix); err != nil {
			return err
		}
		ruleSetID = id
		return tx.Commit()
	})
	if err != nil {
		return OpenAPIRuleSetDetail{}, err
	}
	return LoadOpenAPIRuleSet(ctx, ruleSetID)
}

// UpdateOpenAPIRuleSetOverrides regenerates the current revision with new
// overrides.
func UpdateOpenAPIRuleSetOverrides(ctx context.Context, ruleSetID int64, overrides, actor string) (OpenAPIRuleSetDetail, error) {
	return regenerateOpenAPIRuleSet(ctx, ruleSetID, OpenAPIRuleChangeOverrides, actor, func(string) (string, error) {
		if _, err := openapirules.ParseOverrides([]byte(overrides)); err != nil {
			return "", &OpenAPIRuleSetInputError{Err: err}
		}
		return overrides, nil
	})
}

// SetOpenAPIRuleSetMode switches the whole rule set between detect and
// enforce by setting policy.mode in its overrides.
func SetOpenAPIRuleSetMode(ctx context.Context, ruleSetID int64, mode, actor string) (OpenAPIRuleSetDetail, error) {
	return regenerateOpenAPIRuleSet(ctx, ruleSetID, OpenAPIRuleChangeMode, actor, func(current string) (string, error) {
		next, err := openapirules.SetOverridesMode([]byte(current), mode)
		if err != nil {
			return "", &OpenAPIRuleSetInputError{Err: err}
		}
		return string(next), nil
	})
}

func regenerateOpenAPIRuleSet(ctx context.Context, ruleSetID int64, kind, actor string, nextOverrides func(string) (string, error)) (OpenAPIRuleSetDetail, error) {
	if ruleSetID <= 0 {
		return OpenAPIRuleSetDetail{}, ErrOpenAPIRuleSetNotFound
	}
	actor = clampString(actor, 128)
	now := time.Now().UTC().Unix()
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		set, err := loadOpenAPIRuleSetTx(ctx, tx, driver, ruleSetID)
		if err != nil {
			return err
		}
		current, err := loadOpenAPIRuleSetCurrentRevisionTx(ctx, tx, driver, ruleSetID)
		if err != nil {
			return err
		}
		overrides, err := nextOverrides(current.OverridesYAML)
		if err != nil {
			return err
		}
		files, err := loadOpenAPIRuleSetSourcesTx(ctx, tx, driver, current.RevisionID)
		if err != nil {
			return err
		}
		out, err := generateOpenAPIRules(set.Name, files, current.MainFile, overrides, current.LockYAML)
		if err != nil {
			return err
		}
		if err := insertOpenAPIRuleSetRevisionTx(ctx, tx, driver, ruleSetID, current.RevisionID, kind, files, current.MainFile, overrides, out, actor, now); err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		return OpenAPIRuleSetDetail{}, err
	}
	return LoadOpenAPIRuleSet(ctx, ruleSetID)
}

func ListOpenAPIRuleSets(ctx context.Context) ([]OpenAPIRuleSetRecord, error) {
	out := []OpenAPIRuleSetRecord{}
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		rows, err := db.QueryContext(ctx, `
SELECT rule_set_id FROM center_openapi_rule_sets ORDER BY name`)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			set, err := loadOpenAPIRuleSetTx(ctx, db, driver, id)
			if err != nil {
				return err
			}
			out = append(out, set)
		}
		return nil
	})
	return out, err
}

// LoadOpenAPIRuleSet returns the rule set with its current revision and the
// difference of the rule file from the revision before it.
func LoadOpenAPIRuleSet(ctx context.Context, ruleSetID int64) (OpenAPIRuleSetDetail, error) {
	return LoadOpenAPIRuleSetRevision(ctx, ruleSetID, 0)
}

// LoadOpenAPIRuleSetRevision returns one revision; 0 means the current one.
func LoadOpenAPIRuleSetRevision(ctx context.Context, ruleSetID, revisionID int64) (OpenAPIRuleSetDetail, error) {
	if ruleSetID <= 0 || revisionID < 0 {
		return OpenAPIRuleSetDetail{}, ErrOpenAPIRuleSetNotFound
	}
	var out OpenAPIRuleSetDetail
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		set, err := loadOpenAPIRuleSetTx(ctx, db, driver, ruleSetID)
		if err != nil {
			return err
		}
		if revisionID == 0 {
			revisionID = set.CurrentRevisionID
		}
		rev, err := loadOpenAPIRuleSetRevisionTx(ctx, db, driver, ruleSetID, revisionID)
		if err != nil {
			return err
		}
		revisions, err := listOpenAPIRuleSetRevisionsTx(ctx, db, driver, ruleSetID)
		if err != nil {
			return err
		}
		out = OpenAPIRuleSetDetail{RuleSet: set, Revision: rev, Revisions: revisions}
		for i := range revisions {
			if revisions[i].RevisionID < revisionID {
				prev := revisions[i]
				prevRev, err := loadOpenAPIRuleSetRevisionTx(ctx, db, driver, ruleSetID, prev.RevisionID)
				if err != nil {
					return err
				}
				out.Previous = &prev
				out.ConfDiff = unifiedLineDiff(prevRev.Conf, rev.Conf, "revision "+strconv.FormatInt(prev.RevisionID, 10), "revision "+strconv.FormatInt(rev.RevisionID, 10))
				break
			}
		}
		return nil
	})
	return out, err
}

// DeleteOpenAPIRuleSet removes a rule set that no device carries.
func DeleteOpenAPIRuleSet(ctx context.Context, ruleSetID int64) error {
	openAPIRuleSetDeploymentMu.Lock()
	defer openAPIRuleSetDeploymentMu.Unlock()

	if ruleSetID <= 0 {
		return ErrOpenAPIRuleSetNotFound
	}
	return withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := loadOpenAPIRuleSetTx(ctx, tx, driver, ruleSetID); err != nil {
			return err
		}
		deployments, err := listOpenAPIRuleSetDeploymentsTx(ctx, tx, driver, ruleSetID, "")
		if err != nil {
			return err
		}
		if len(deployments) > 0 {
			return ErrOpenAPIRuleSetDeployed
		}
		for _, stmt := range []string{
			`DELETE FROM center_openapi_rule_set_revisions WHERE rule_set_id = ` + placeholder(driver, 1),
			`DELETE FROM center_openapi_rule_sets WHERE rule_set_id = ` + placeholder(driver, 1),
		} {
			if _, err := tx.ExecContext(ctx, stmt, ruleSetID); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// DeployOpenAPIRuleSet adds a revision's rule file and schemas to the
// device's current WAF rule bundle and assigns the result to the device.
// Files from an earlier deployment of the same rule set are replaced.
func DeployOpenAPIRuleSet(ctx context.Context, in OpenAPIRuleSetDeploy) (OpenAPIRuleSetDeployResult, error) {
	return changeOpenAPIRuleSetOnDevice(ctx, in, false)
}

// RemoveOpenAPIRuleSetFromDevice assigns the device's current WAF rule
// bundle without the rule set's files.
func RemoveOpenAPIRuleSetFromDevice(ctx context.Context, in OpenAPIRuleSetDeploy) (OpenAPIRuleSetDeployResult, error) {
	return changeOpenAPIRuleSetOnDevice(ctx, in, true)
}

func changeOpenAPIRuleSetOnDevice(ctx context.Context, in OpenAPIRuleSetDeploy, remove bool) (OpenAPIRuleSetDeployResult, error) {
	openAPIRuleSetDeploymentMu.Lock()
	defer openAPIRuleSetDeploymentMu.Unlock()

	in.DeviceID = strings.TrimSpace(in.DeviceID)
	in.Reason = clampString(in.Reason, 512)
	in.Actor = clampString(in.Actor, 128)
	if !deviceIDPattern.MatchString(in.DeviceID) {
		return OpenAPIRuleSetDeployResult{}, ErrDeviceStatusNotFound
	}
	if in.RuleSetID <= 0 || in.RevisionID < 0 {
		return OpenAPIRuleSetDeployResult{}, ErrOpenAPIRuleSetNotFound
	}
	if in.DeployedAtUnix <= 0 {
		in.DeployedAtUnix = time.Now().UTC().Unix()
	}
	// A new request would replace one the device has not applied yet, and
	// it is built from the rules the device runs now, so the earlier
	// request's changes would be lost. The deployment view also clears a
	// request that the device has finished.
	view, err := WAFRulesDeploymentForDevice(ctx, in.DeviceID)
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, err
	}
	if view.Assignment != nil {
		return OpenAPIRuleSetDeployResult{}, ErrOpenAPIRuleSetRequestPending
	}

	var (
		set     OpenAPIRuleSetRecord
		rev     OpenAPIRuleSetRevision
		current []WAFRuleBundleFileRecord
	)
	err = withCenterDB(ctx, func(db *sql.DB, driver string) error {
		var err error
		set, err = loadOpenAPIRuleSetTx(ctx, db, driver, in.RuleSetID)
		if err != nil {
			return err
		}
		if !remove {
			revisionID := in.RevisionID
			if revisionID == 0 {
				revisionID = set.CurrentRevisionID
			}
			rev, err = loadOpenAPIRuleSetRevisionTx(ctx, db, driver, in.RuleSetID, revisionID)
			if err != nil {
				return err
			}
		}
		snapshot, found, err := latestWAFRuleSnapshotTx(ctx, db, driver, in.DeviceID)
		if err != nil {
			return err
		}
		if !found || !hex64Pattern.MatchString(snapshot.BundleRevision) {
			return ErrOpenAPIRuleSetNoCurrentRules
		}
		if _, found, err := loadWAFRuleBundleTx(ctx, db, driver, in.DeviceID, snapshot.BundleRevision); err != nil {
			return err
		} else if !found {
			return ErrOpenAPIRuleSetNoCurrentRules
		}
		current, err = listWAFRuleBundleFilesTx(ctx, db, driver, in.DeviceID, snapshot.BundleRevision, true)
		return err
	})
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, err
	}

	files, confPath, confKind, err := mergeOpenAPIRuleFiles(current, set.Name, rev, remove)
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, err
	}
	built, err := edgeartifactbundle.BuildBundle(files, time.Unix(in.DeployedAtUnix, 0).UTC())
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, ErrWAFRuleInvalid
	}
	parsed, err := edgeartifactbundle.Parse(built.Compressed)
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, ErrWAFRuleInvalid
	}
	stored, err := StoreRuleArtifactBundle(ctx, RuleArtifactBundleInsert{
		DeviceID:         in.DeviceID,
		BundleRevision:   parsed.Revision,
		BundleHash:       parsed.BundleHash,
		CompressedSize:   parsed.CompressedSize,
		UncompressedSize: parsed.UncompressedSize,
		FileCount:        parsed.FileCount,
		Files:            parsed.Files,
		ReceivedAtUnix:   in.DeployedAtUnix,
		Source:           RuleArtifactBundleSourceCenter,
	})
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			return OpenAPIRuleSetDeployResult{}, err
		}
		return OpenAPIRuleSetDeployResult{}, ErrWAFRuleInvalid
	}
	reason := in.Reason
	if strings.TrimSpace(reason) == "" {
		if remove {
			reason = "remove OpenAPI rules " + set.Name
		} else {
			reason = fmt.Sprintf("OpenAPI rules %s revision %d (%s)", set.Name, rev.RevisionID, rev.Mode)
		}
	}
	assignment, err := AssignWAFRuleBundleToDevice(ctx, WAFRuleAssignmentUpdate{
		DeviceID:       in.DeviceID,
		BundleRevision: stored.BundleRevision,
		Reason:         reason,
		AssignedBy:     in.Actor,
		AssignedAtUnix: in.DeployedAtUnix,
	})
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, err
	}
	out := OpenAPIRuleSetDeployResult{
		Bundle: WAFRuleBundleRecord{
			DeviceID:         stored.DeviceID,
			BundleRevision:   stored.BundleRevision,
			BundleHash:       stored.BundleHash,
			CompressedSize:   stored.CompressedSize,
			UncompressedSize: stored.UncompressedSize,
			FileCount:        stored.FileCount,
			CreatedAtUnix:    stored.CreatedAtUnix,
			CreatedAt:        stored.CreatedAt,
			Source:           stored.Source,
		},
		Assignment: &assignment,
		ConfPath:   confPath,
		ConfKind:   confKind,
	}
	err = withCenterDB(ctx, func(db *sql.DB, driver string) error {
		if remove {
			_, err := db.ExecContext(ctx, `
DELETE FROM center_openapi_rule_set_deployments
 WHERE rule_set_id = `+placeholder(driver, 1)+` AND device_id = `+placeholder(driver, 2), in.RuleSetID, in.DeviceID)
			return err
		}
		d := OpenAPIRuleSetDeployment{
			RuleSetID:      in.RuleSetID,
			DeviceID:       in.DeviceID,
			RevisionID:     rev.RevisionID,
			BundleRevision: stored.BundleRevision,
			Mode:           rev.Mode,
			DeployedBy:     in.Actor,
			DeployedAtUnix: in.DeployedAtUnix,
		}
		if err := upsertOpenAPIRuleSetDeploymentTx(ctx, db, driver, d); err != nil {
			return err
		}
		out.Deployment = &d
		return nil
	})
	if err != nil {
		return OpenAPIRuleSetDeployResult{}, err
	}
	return out, nil
}

var openAPIRuleIDRangePattern = regexp.MustCompile(`(?m)^# rule ids: (\d+)-(\d+)$`)

// isOpenAPIRuleFile reports whether a bundle file was generated for some
// OpenAPI rule set, and for which.
func openAPIRuleFileOwner(p string) (string, bool) {
	base := path.Base(p)
	if strings.HasPrefix(base, openapirules.CRSRuleFilePrefix) && strings.HasSuffix(base, ".conf") {
		return strings.TrimSuffix(strings.TrimPrefix(base, openapirules.CRSRuleFilePrefix), ".conf"), true
	}
	if rest, ok := strings.CutPrefix(p, openAPIRuleAssetRoot+"/"); ok {
		name, _, _ := strings.Cut(rest, "/")
		return strings.TrimSuffix(name, ".conf"), true
	}
	return "", false
}

// openAPIRuleConfPlacement chooses where the rule file goes. It must run
// before the CRS, so it goes into the CRS rules directory under a name that
// sorts before REQUEST-901-INITIALIZATION.conf, where the CRS expects rule
// exclusions that apply before it. A gateway without CRS rules loads it as
// a base rule file instead.
func openAPIRuleConfPlacement(files []WAFRuleBundleFileRecord, name string) (string, string) {
	var dirs []string
	for _, f := range files {
		if f.Kind == openAPIRuleKindCRSAsset && path.Base(f.Path) == openAPIRuleCRSAnchorFile {
			dirs = append(dirs, path.Dir(f.Path))
		}
	}
	if len(dirs) > 0 {
		sort.Strings(dirs)
		return dirs[0] + "/" + openapirules.CRSRuleFileName(name), openAPIRuleKindCRSAsset
	}
	return openAPIRuleAssetRoot + "/" + name + ".conf", openAPIRuleKindBase
}

func mergeOpenAPIRuleFiles(current []WAFRuleBundleFileRecord, name string, rev OpenAPIRuleSetRevision, remove bool) ([]edgeartifactbundle.RuleFile, string, string, error) {
	confPath, confKind := openAPIRuleConfPlacement(current, name)
	var lo, hi int
	if !remove {
		lo, hi = openAPIRuleIDRange(rev.Conf)
	}
	out := make([]edgeartifactbundle.RuleFile, 0, len(current)+len(rev.Schemas)+1)
	for _, f := range current {
		if owner, ok := openAPIRuleFileOwner(f.Path); ok {
			if owner == name {
				continue
			}
			if !remove && strings.HasSuffix(f.Path, ".conf") {
				if olo, ohi := openAPIRuleIDRange(string(f.Body)); olo > 0 && olo <= hi && lo <= ohi {
					return nil, "", "", fmt.Errorf("%w: %s uses %d-%d", ErrOpenAPIRuleSetIDRangeInUse, f.Path, olo, ohi)
				}
			}
		}
		out = append(out, edgeartifactbundle.RuleFile{
			Path:     f.Path,
			Kind:     f.Kind,
			ETag:     f.ETag,
			Disabled: f.Disabled,
			Body:     f.Body,
		})
	}
	if remove {
		return out, confPath, confKind, nil
	}
	add := func(p, kind, body string) {
		out = append(out, edgeartifactbundle.RuleFile{
			Path: p,
			Kind: kind,
			ETag: bypassconf.ComputeETag([]byte(body)),
			Body: []byte(body),
		})
	}
	add(confPath, confKind, rev.Conf)
	for _, s := range rev.Schemas {
		add(s.Path, openAPIRuleKindCRSAsset, s.Body)
	}
	return out, confPath, confKind, nil
}

func openAPIRuleIDRange(conf string) (int, int) {
	m := openAPIRuleIDRangePattern.FindStringSubmatch(conf)
	if m == nil {
		return 0, 0
	}
	lo, _ := strconv.Atoi(m[1])
	hi, _ := strconv.Atoi(m[2])
	return lo, hi
}

func findOpenAPIRuleSetByNameTx(ctx context.Context, q queryer, driver, name string) (int64, bool, error) {
	var id int64
	err := q.QueryRowContext(ctx, `
SELECT rule_set_id FROM center_openapi_rule_sets WHERE name = `+placeholder(driver, 1), name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

type openAPIRuleExecer interface {
	queryer
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertOpenAPIRuleSetTx(ctx context.Context, q openAPIRuleExecer, driver, name, actor string, now int64) (int64, error) {
	switch driver {
	case "pgsql":
		var id int64
		err := q.QueryRowContext(ctx, `
INSERT INTO center_openapi_rule_sets (name, current_revision_id, created_by, created_at_unix, updated_at_unix)
VALUES (`+placeholders(driver, 5, 1)+`)
RETURNING rule_set_id`, name, 0, actor, now, now).Scan(&id)
		return id, err
	default:
		res, err := q.ExecContext(ctx, `
INSERT INTO center_openapi_rule_sets (name, current_revision_id, created_by, created_at_unix, updated_at_unix)
VALUES (`+placeholders(driver, 5, 1)+`)`, name, 0, actor, now, now)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
}

// insertOpenAPIRuleSetRevisionTx stores a revision that was generated from
// baseRevisionID and makes it the current one. When another request changed
// the rule set in between, the revision is refused: its lock would not know
// the rule IDs that the other change assigned.
func insertOpenAPIRuleSetRevisionTx(ctx context.Context, q openAPIRuleExecer, driver string, ruleSetID, baseRevisionID int64, kind string, files []openapirules.File, mainFile, overrides string, out *openapirules.Output, actor string, now int64) error {
	stored := make([]storedSourceFile, 0, len(files))
	for _, f := range files {
		stored = append(stored, storedSourceFile{Path: f.Path, Data: f.Data})
	}
	sort.Slice(stored, func(i, j int) bool { return stored[i].Path < stored[j].Path })
	sourcesJSON, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	schemas := make([]OpenAPIRuleSetFile, 0, len(out.Schemas))
	for _, s := range out.Schemas {
		schemas = append(schemas, OpenAPIRuleSetFile{Path: s.Path, SizeBytes: len(s.Data), Body: string(s.Data)})
	}
	schemasJSON, err := json.Marshal(schemas)
	if err != nil {
		return err
	}
	warnings := out.Warnings
	if warnings == nil {
		warnings = []openapirules.Warning{}
	}
	warningsJSON, err := json.Marshal(warnings)
	if err != nil {
		return err
	}
	args := []any{
		ruleSetID, kind, out.IR.Source.SHA256, mainFile, sourcesJSON, overrides, out.IR.Policy.Mode,
		openapirules.GeneratorVersion, string(out.IRYAML), string(out.Conf), string(schemasJSON),
		string(out.Lock), string(warningsJSON), out.RuleCount, actor, now,
	}
	const cols = `(rule_set_id, change_kind, source_sha256, main_file, source_files, overrides_yaml, mode,
     generator_version, ir_yaml, conf_text, schemas_json, lock_yaml, warnings_json, rule_count,
     created_by, created_at_unix)`
	var revisionID int64
	switch driver {
	case "pgsql":
		if err := q.QueryRowContext(ctx, `
INSERT INTO center_openapi_rule_set_revisions `+cols+`
VALUES (`+placeholders(driver, len(args), 1)+`)
RETURNING revision_id`, args...).Scan(&revisionID); err != nil {
			return err
		}
	default:
		res, err := q.ExecContext(ctx, `
INSERT INTO center_openapi_rule_set_revisions `+cols+`
VALUES (`+placeholders(driver, len(args), 1)+`)`, args...)
		if err != nil {
			return err
		}
		revisionID, err = res.LastInsertId()
		if err != nil {
			return err
		}
	}
	res, err := q.ExecContext(ctx, `
UPDATE center_openapi_rule_sets
   SET current_revision_id = `+placeholder(driver, 1)+`, updated_at_unix = `+placeholder(driver, 2)+`
 WHERE rule_set_id = `+placeholder(driver, 3)+` AND current_revision_id = `+placeholder(driver, 4), revisionID, now, ruleSetID, baseRevisionID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrOpenAPIRuleSetChanged
	}
	return pruneOpenAPIRuleSetRevisionsTx(ctx, q, driver, ruleSetID)
}

// pruneOpenAPIRuleSetRevisionsTx keeps the newest revisions and every
// revision that a device still carries.
func pruneOpenAPIRuleSetRevisionsTx(ctx context.Context, q openAPIRuleExecer, driver string, ruleSetID int64) error {
	_, err := q.ExecContext(ctx, `
DELETE FROM center_openapi_rule_set_revisions
 WHERE rule_set_id = `+placeholder(driver, 1)+`
   AND revision_id NOT IN (
       SELECT revision_id FROM (
           SELECT revision_id FROM center_openapi_rule_set_revisions
            WHERE rule_set_id = `+placeholder(driver, 2)+`
            ORDER BY revision_id DESC
            LIMIT `+strconv.Itoa(maxOpenAPIRuleSetRevision)+`
       ) newest
   )
   AND revision_id NOT IN (
       SELECT revision_id FROM center_openapi_rule_set_deployments WHERE rule_set_id = `+placeholder(driver, 3)+`
   )`, ruleSetID, ruleSetID, ruleSetID)
	return err
}

func upsertOpenAPIRuleSetDeploymentTx(ctx context.Context, q openAPIRuleExecer, driver string, d OpenAPIRuleSetDeployment) error {
	args := []any{d.RuleSetID, d.DeviceID, d.RevisionID, d.BundleRevision, d.Mode, d.DeployedBy, d.DeployedAtUnix}
	switch driver {
	case "mysql":
		_, err := q.ExecContext(ctx, `
INSERT INTO center_openapi_rule_set_deployments
    (rule_set_id, device_id, revision_id, bundle_revision, mode, deployed_by, deployed_at_unix)
VALUES (`+placeholders(driver, 7, 1)+`)
ON DUPLICATE KEY UPDATE
    revision_id = VALUES(revision_id),
    bundle_revision = VALUES(bundle_revision),
    mode = VALUES(mode),
    deployed_by = VALUES(deployed_by),
    deployed_at_unix = VALUES(deployed_at_unix)`, args...)
		return err
	default:
		_, err := q.ExecContext(ctx, `
INSERT INTO center_openapi_rule_set_deployments
    (rule_set_id, device_id, revision_id, bundle_revision, mode, deployed_by, deployed_at_unix)
VALUES (`+placeholders(driver, 7, 1)+`)
ON CONFLICT (rule_set_id, device_id) DO UPDATE SET
    revision_id = excluded.revision_id,
    bundle_revision = excluded.bundle_revision,
    mode = excluded.mode,
    deployed_by = excluded.deployed_by,
    deployed_at_unix = excluded.deployed_at_unix`, args...)
		return err
	}
}

func loadOpenAPIRuleSetTx(ctx context.Context, q queryerWithRows, driver string, ruleSetID int64) (OpenAPIRuleSetRecord, error) {
	var set OpenAPIRuleSetRecord
	err := q.QueryRowContext(ctx, `
SELECT rule_set_id, name, current_revision_id, created_by, created_at_unix, updated_at_unix
  FROM center_openapi_rule_sets
 WHERE rule_set_id = `+placeholder(driver, 1), ruleSetID).Scan(
		&set.RuleSetID, &set.Name, &set.CurrentRevisionID, &set.CreatedBy, &set.CreatedAtUnix, &set.UpdatedAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return OpenAPIRuleSetRecord{}, ErrOpenAPIRuleSetNotFound
	}
	if err != nil {
		return OpenAPIRuleSetRecord{}, err
	}
	if set.CurrentRevisionID > 0 {
		var warningsJSON, irYAML string
		err := q.QueryRowContext(ctx, `
SELECT mode, rule_count, warnings_json, source_sha256, ir_yaml
  FROM center_openapi_rule_set_revisions
 WHERE revision_id = `+placeholder(driver, 1), set.CurrentRevisionID).Scan(
			&set.Mode, &set.RuleCount, &warningsJSON, &set.SourceSHA256, &irYAML)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return OpenAPIRuleSetRecord{}, err
		}
		var warnings []openapirules.Warning
		_ = json.Unmarshal([]byte(warningsJSON), &warnings)
		set.WarningCount = len(warnings)
		set.SourceTitle, set.SourceVersion = irSourceTitle(irYAML)
	}
	deployments, err := listOpenAPIRuleSetDeploymentsTx(ctx, q, driver, ruleSetID, set.Name)
	if err != nil {
		return OpenAPIRuleSetRecord{}, err
	}
	set.Deployments = deployments
	return set, nil
}

// irSourceTitle reads the title and version from the IR without decoding
// the whole document.
func irSourceTitle(irYAML string) (string, string) {
	var doc struct {
		Source openapirules.Source `yaml:"source"`
	}
	if err := yaml.Unmarshal([]byte(irYAML), &doc); err != nil {
		return "", ""
	}
	return doc.Source.Title, doc.Source.Version
}

// listOpenAPIRuleSetDeploymentsTx lists where a rule set is deployed. With
// the rule set's name it also reads each deployment's state.
func listOpenAPIRuleSetDeploymentsTx(ctx context.Context, q queryerWithRows, driver string, ruleSetID int64, name string) ([]OpenAPIRuleSetDeployment, error) {
	rows, err := q.QueryContext(ctx, `
SELECT rule_set_id, device_id, revision_id, bundle_revision, mode, deployed_by, deployed_at_unix
  FROM center_openapi_rule_set_deployments
 WHERE rule_set_id = `+placeholder(driver, 1)+`
 ORDER BY device_id`, ruleSetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenAPIRuleSetDeployment{}
	for rows.Next() {
		var d OpenAPIRuleSetDeployment
		if err := rows.Scan(&d.RuleSetID, &d.DeviceID, &d.RevisionID, &d.BundleRevision, &d.Mode, &d.DeployedBy, &d.DeployedAtUnix); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if name == "" {
		return out, nil
	}
	for i := range out {
		if err := fillOpenAPIDeploymentStateTx(ctx, q, driver, name, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// fillOpenAPIDeploymentStateTx reads the deployment's state from what the
// device reports. The device runs the deployment when its current bundle
// holds the rule file of the deployed revision, which stays true when
// another rule set is deployed to the device later.
func fillOpenAPIDeploymentStateTx(ctx context.Context, q queryerWithRows, driver, name string, d *OpenAPIRuleSetDeployment) error {
	snapshot, found, err := latestWAFRuleSnapshotTx(ctx, q, driver, d.DeviceID)
	if err != nil {
		return err
	}
	if found && snapshot.BundleRevision == d.BundleRevision {
		d.State = OpenAPIDeploymentApplied
		return nil
	}
	if found && hex64Pattern.MatchString(snapshot.BundleRevision) {
		var conf string
		err := q.QueryRowContext(ctx, `
SELECT conf_text FROM center_openapi_rule_set_revisions WHERE revision_id = `+placeholder(driver, 1), d.RevisionID).Scan(&conf)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		files, err := listWAFRuleBundleFilesTx(ctx, q, driver, d.DeviceID, snapshot.BundleRevision, false)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(conf))
		want := hex.EncodeToString(sum[:])
		for _, f := range files {
			if owner, ok := openAPIRuleFileOwner(f.Path); ok && owner == name && strings.HasSuffix(f.Path, ".conf") && f.SHA256 == want {
				d.State = OpenAPIDeploymentApplied
				return nil
			}
		}
	}
	if status, found, err := loadWAFRuleApplyStatusTx(ctx, q, driver, d.DeviceID); err != nil {
		return err
	} else if found && status.DesiredBundleRevision == d.BundleRevision && (status.ApplyState == "failed" || status.ApplyState == "blocked") {
		d.State = OpenAPIDeploymentFailed
		d.ApplyError = status.ApplyError
		return nil
	}
	if assignment, found, err := loadWAFRuleAssignmentTx(ctx, q, driver, d.DeviceID); err != nil {
		return err
	} else if found && assignment.BundleRevision == d.BundleRevision {
		d.State = OpenAPIDeploymentPending
		return nil
	}
	d.State = OpenAPIDeploymentReplaced
	return nil
}

func loadOpenAPIRuleSetCurrentRevisionTx(ctx context.Context, q queryerWithRows, driver string, ruleSetID int64) (OpenAPIRuleSetRevision, error) {
	var current int64
	err := q.QueryRowContext(ctx, `
SELECT current_revision_id FROM center_openapi_rule_sets WHERE rule_set_id = `+placeholder(driver, 1), ruleSetID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return OpenAPIRuleSetRevision{}, ErrOpenAPIRuleSetNotFound
	}
	if err != nil {
		return OpenAPIRuleSetRevision{}, err
	}
	return loadOpenAPIRuleSetRevisionTx(ctx, q, driver, ruleSetID, current)
}

func loadOpenAPIRuleSetRevisionTx(ctx context.Context, q queryerWithRows, driver string, ruleSetID, revisionID int64) (OpenAPIRuleSetRevision, error) {
	var rev OpenAPIRuleSetRevision
	var sources []byte
	var schemasJSON, warningsJSON string
	err := q.QueryRowContext(ctx, `
SELECT revision_id, rule_set_id, change_kind, source_sha256, main_file, source_files, overrides_yaml,
       mode, generator_version, ir_yaml, conf_text, schemas_json, lock_yaml, warnings_json,
       rule_count, created_by, created_at_unix
  FROM center_openapi_rule_set_revisions
 WHERE rule_set_id = `+placeholder(driver, 1)+` AND revision_id = `+placeholder(driver, 2), ruleSetID, revisionID).Scan(
		&rev.RevisionID, &rev.RuleSetID, &rev.ChangeKind, &rev.SourceSHA256, &rev.MainFile, &sources, &rev.OverridesYAML,
		&rev.Mode, &rev.GeneratorVersion, &rev.IRYAML, &rev.Conf, &schemasJSON, &rev.LockYAML, &warningsJSON,
		&rev.RuleCount, &rev.CreatedBy, &rev.CreatedAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return OpenAPIRuleSetRevision{}, ErrOpenAPIRuleSetNotFound
	}
	if err != nil {
		return OpenAPIRuleSetRevision{}, err
	}
	var stored []storedSourceFile
	if err := json.Unmarshal(sources, &stored); err != nil {
		return OpenAPIRuleSetRevision{}, err
	}
	rev.SourceFiles = make([]OpenAPIRuleSetFile, 0, len(stored))
	for _, f := range stored {
		rev.SourceFiles = append(rev.SourceFiles, OpenAPIRuleSetFile{Path: f.Path, SizeBytes: len(f.Data)})
	}
	if err := json.Unmarshal([]byte(schemasJSON), &rev.Schemas); err != nil {
		return OpenAPIRuleSetRevision{}, err
	}
	if err := json.Unmarshal([]byte(warningsJSON), &rev.Warnings); err != nil {
		return OpenAPIRuleSetRevision{}, err
	}
	return rev, nil
}

func loadOpenAPIRuleSetSourcesTx(ctx context.Context, q queryer, driver string, revisionID int64) ([]openapirules.File, error) {
	var sources []byte
	if err := q.QueryRowContext(ctx, `
SELECT source_files FROM center_openapi_rule_set_revisions WHERE revision_id = `+placeholder(driver, 1), revisionID).Scan(&sources); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOpenAPIRuleSetNotFound
		}
		return nil, err
	}
	var stored []storedSourceFile
	if err := json.Unmarshal(sources, &stored); err != nil {
		return nil, err
	}
	files := make([]openapirules.File, 0, len(stored))
	for _, f := range stored {
		files = append(files, openapirules.File{Path: f.Path, Data: f.Data})
	}
	return files, nil
}

func listOpenAPIRuleSetRevisionsTx(ctx context.Context, q queryerWithRows, driver string, ruleSetID int64) ([]OpenAPIRuleSetRevisionSummary, error) {
	rows, err := q.QueryContext(ctx, `
SELECT revision_id, change_kind, source_sha256, mode, rule_count, warnings_json, created_by, created_at_unix
  FROM center_openapi_rule_set_revisions
 WHERE rule_set_id = `+placeholder(driver, 1)+`
 ORDER BY revision_id DESC
 LIMIT 50`, ruleSetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenAPIRuleSetRevisionSummary{}
	for rows.Next() {
		var s OpenAPIRuleSetRevisionSummary
		var warningsJSON string
		if err := rows.Scan(&s.RevisionID, &s.ChangeKind, &s.SourceSHA256, &s.Mode, &s.RuleCount, &warningsJSON, &s.CreatedBy, &s.CreatedAtUnix); err != nil {
			return nil, err
		}
		var warnings []openapirules.Warning
		_ = json.Unmarshal([]byte(warningsJSON), &warnings)
		s.WarningCount = len(warnings)
		out = append(out, s)
	}
	return out, rows.Err()
}
