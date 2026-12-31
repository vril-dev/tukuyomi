package center

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/wafexclusion"
)

// The exclusions that Center manages are one JSON text in config_blobs, as its settings
// are, so the schema of the DB stays the same and an update can be undone.
const (
	wafExclusionsBlobKey         = "center_waf_exclusions"
	wafExclusionStateBlobPrefix  = "center_waf_exclusion_state:"
	wafExclusionsSnapshotDomain  = "waf_exclusions"
	wafExclusionsSchemaVersion   = 1
	maxWAFExclusionDevices       = 1000
	maxWAFExclusionStateErrBytes = 1024

	WAFExclusionStateUnsupported = "unsupported"
	WAFExclusionStatePending     = "pending"
	WAFExclusionStateApplied     = "applied"
	WAFExclusionStateFailed      = "failed"
)

var (
	ErrWAFExclusionInvalid  = errors.New("invalid WAF exclusion")
	ErrWAFExclusionNotFound = errors.New("WAF exclusion not found")
	ErrWAFExclusionConflict = errors.New("WAF exclusions conflict")
	// ErrWAFExclusionSetChanged is the error of a Gateway that asks for a set that is no
	// longer the current one.
	ErrWAFExclusionSetChanged = errors.New("the WAF exclusions of the device have changed")
)

// WAFExclusionRecord is an exclusion and the devices that get it. Its ID is center_id.
type WAFExclusionRecord struct {
	wafexclusion.Exclusion
	Devices   []string  `json:"devices"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

type wafExclusionDocument struct {
	SchemaVersion int                  `json:"schema_version"`
	NextID        int                  `json:"next_id"`
	Exclusions    []WAFExclusionRecord `json:"exclusions"`
}

// wafExclusionSnapshot is the domain of the configuration snapshot in which a Gateway
// reports its exclusions.
type wafExclusionSnapshot struct {
	CenterRevision string `json:"center_revision"`
	CenterError    *struct {
		Revision string `json:"revision"`
		Message  string `json:"message"`
	} `json:"center_error"`
	Count       int                      `json:"count"`
	CenterCount int                      `json:"center_count"`
	Omitted     bool                     `json:"omitted"`
	Exclusions  []wafexclusion.Exclusion `json:"exclusions"`
}

// wafExclusionDeviceReport is what Center keeps of a snapshot of a device. It is current
// while SnapshotRevision is that of the last snapshot: a Center of v1.9.0 on the same DB
// stores snapshots without it.
type wafExclusionDeviceReport struct {
	DeviceID         string `json:"device_id"`
	SnapshotRevision string `json:"snapshot_revision"`
	// Supported is false for a Gateway that reports no exclusions.
	Supported      bool   `json:"supported"`
	CenterRevision string `json:"center_revision,omitempty"`
	ErrorRevision  string `json:"error_revision,omitempty"`
	Error          string `json:"error,omitempty"`
	LocalCount     int    `json:"local_count"`
	CenterCount    int    `json:"center_count"`
	ReportedAtUnix int64  `json:"reported_at_unix"`
}

type WAFExclusionDeviceState struct {
	DeviceID       string `json:"device_id"`
	State          string `json:"state"`
	Error          string `json:"error,omitempty"`
	DesiredCount   int    `json:"desired_count"`
	LocalCount     int    `json:"local_count"`
	ReportedAtUnix int64  `json:"reported_at_unix,omitempty"`
}

type WAFExclusionsView struct {
	ETag       string
	Exclusions []WAFExclusionRecord
	Devices    []WAFExclusionDeviceState
}

type WAFExclusionSet struct {
	Raw      []byte
	Revision string
	Count    int
}

func (d wafExclusionDocument) validate() error {
	if len(d.Exclusions) > wafexclusion.MaxExclusions {
		return fmt.Errorf("%w: %v", ErrWAFExclusionInvalid, wafexclusion.ErrTooMany)
	}
	ids := make(map[int]struct{}, len(d.Exclusions))
	for _, record := range d.Exclusions {
		if _, ok := ids[record.CenterID]; ok || record.CenterID >= d.NextID {
			return fmt.Errorf("%w: ID %d is used twice or is not below next_id", ErrWAFExclusionInvalid, record.CenterID)
		}
		ids[record.CenterID] = struct{}{}
		if _, _, err := wafexclusion.MarshalCenterSet([]wafexclusion.Exclusion{record.Exclusion}); err != nil {
			return fmt.Errorf("%w: %v", ErrWAFExclusionInvalid, err)
		}
		if len(record.Devices) > maxWAFExclusionDevices {
			return fmt.Errorf("%w: at most %d devices are possible", ErrWAFExclusionInvalid, maxWAFExclusionDevices)
		}
		devices := make(map[string]struct{}, len(record.Devices))
		for _, deviceID := range record.Devices {
			if _, ok := devices[deviceID]; ok || !deviceIDPattern.MatchString(deviceID) {
				return fmt.Errorf("%w: device_id is not valid or named twice", ErrWAFExclusionInvalid)
			}
			devices[deviceID] = struct{}{}
		}
	}
	return nil
}

// wafExclusionIndex is a list that is only read. Every status of every device needs it, so
// the last one is kept until its ETag, a hash of the text, changes.
type wafExclusionIndex struct {
	etag     string
	doc      wafExclusionDocument
	byDevice map[string][]int

	mu   sync.Mutex
	sets map[string]WAFExclusionSet
}

var lastWAFExclusionIndex atomic.Pointer[wafExclusionIndex]

func newWAFExclusionIndex(doc wafExclusionDocument, etag string) *wafExclusionIndex {
	index := &wafExclusionIndex{etag: etag, doc: doc, byDevice: map[string][]int{}, sets: map[string]WAFExclusionSet{}}
	for i, record := range doc.Exclusions {
		for _, deviceID := range record.Devices {
			index.byDevice[deviceID] = append(index.byDevice[deviceID], i)
		}
	}
	return index
}

// setForDevice returns every exclusion that the device should have from Center. Devices
// with the same exclusions share one text.
func (x *wafExclusionIndex) setForDevice(deviceID string) (WAFExclusionSet, error) {
	positions := x.byDevice[deviceID]
	key := fmt.Sprint(positions)
	x.mu.Lock()
	defer x.mu.Unlock()
	if set, ok := x.sets[key]; ok {
		return set, nil
	}
	list := make([]wafexclusion.Exclusion, 0, len(positions))
	for _, i := range positions {
		list = append(list, x.doc.Exclusions[i].Exclusion)
	}
	raw, revision, err := wafexclusion.MarshalCenterSet(list)
	if err != nil {
		return WAFExclusionSet{}, err
	}
	set := WAFExclusionSet{Raw: raw, Revision: revision, Count: len(list)}
	x.sets[key] = set
	return set, nil
}

func loadWAFExclusionIndex(ctx context.Context, q queryer, driver string) (*wafExclusionIndex, error) {
	var etag string
	err := q.QueryRowContext(ctx, `SELECT etag FROM config_blobs WHERE config_key = `+placeholder(driver, 1), wafExclusionsBlobKey).Scan(&etag)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if last := lastWAFExclusionIndex.Load(); last != nil && etag != "" && last.etag == etag {
		return last, nil
	}
	doc, etag, err := loadWAFExclusionDocumentTx(ctx, q, driver)
	if err != nil {
		return nil, err
	}
	index := newWAFExclusionIndex(doc, etag)
	lastWAFExclusionIndex.Store(index)
	return index, nil
}

func loadWAFExclusionDocumentTx(ctx context.Context, q queryer, driver string) (wafExclusionDocument, string, error) {
	doc := wafExclusionDocument{SchemaVersion: wafExclusionsSchemaVersion, NextID: 1}
	var raw, etag string
	err := q.QueryRowContext(ctx, `SELECT raw_text, etag FROM config_blobs WHERE config_key = `+placeholder(driver, 1), wafExclusionsBlobKey).Scan(&raw, &etag)
	if errors.Is(err, sql.ErrNoRows) {
		return doc, "", nil
	}
	if err != nil {
		return doc, "", err
	}
	doc = wafExclusionDocument{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return doc, "", fmt.Errorf("WAF exclusions: %w", err)
	}
	if doc.SchemaVersion != wafExclusionsSchemaVersion {
		return doc, "", fmt.Errorf("WAF exclusions: schema_version %d is not known", doc.SchemaVersion)
	}
	return doc, etag, nil
}

// saveWAFExclusionDocumentTx stores the list if it still has the ETag, which is empty
// for a list that has never been stored.
func saveWAFExclusionDocumentTx(ctx context.Context, tx *sql.Tx, driver, etag string, doc wafExclusionDocument) (string, error) {
	if err := doc.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	nextETag := hex.EncodeToString(sum[:])
	if nextETag == etag {
		return etag, nil
	}
	now := time.Now().UTC()
	if etag == "" {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO config_blobs (config_key, raw_text, etag, updated_at_unix, updated_at)
VALUES (`+placeholders(driver, 5, 1)+`)`, wafExclusionsBlobKey, string(raw), nextETag, now.Unix(), now.Format(time.RFC3339Nano)); err != nil {
			if isUniqueConstraintError(err) {
				return "", ErrWAFExclusionConflict
			}
			return "", fmt.Errorf("store the WAF exclusions: %w", err)
		}
		return nextETag, nil
	}
	result, err := tx.ExecContext(ctx, `
UPDATE config_blobs
   SET raw_text = `+placeholder(driver, 1)+`,
       etag = `+placeholder(driver, 2)+`,
       updated_at_unix = `+placeholder(driver, 3)+`,
       updated_at = `+placeholder(driver, 4)+`
 WHERE config_key = `+placeholder(driver, 5)+`
   AND etag = `+placeholder(driver, 6),
		string(raw), nextETag, now.Unix(), now.Format(time.RFC3339Nano), wafExclusionsBlobKey, etag)
	if err != nil {
		return "", err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return "", errors.Join(ErrWAFExclusionConflict, err)
	}
	return nextETag, nil
}

// changeWAFExclusions loads the list, changes it and stores it. A Gateway gets the change
// with its next status.
func changeWAFExclusions(ctx context.Context, expectedETag string, change func(tx *sql.Tx, driver string, doc *wafExclusionDocument) (WAFExclusionRecord, error)) (WAFExclusionRecord, string, error) {
	var out WAFExclusionRecord
	var etag string
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		doc, current, err := loadWAFExclusionDocumentTx(ctx, tx, driver)
		if err != nil {
			return err
		}
		if expectedETag = strings.TrimSpace(expectedETag); expectedETag != "" && expectedETag != current {
			return ErrWAFExclusionConflict
		}
		if out, err = change(tx, driver, &doc); err != nil {
			return err
		}
		changed := newWAFExclusionIndex(doc, "")
		for _, deviceID := range out.Devices {
			if _, err := changed.setForDevice(deviceID); err != nil {
				return fmt.Errorf("%w: device %s: %v", ErrWAFExclusionInvalid, deviceID, err)
			}
		}
		if etag, err = saveWAFExclusionDocumentTx(ctx, tx, driver, current, doc); err != nil {
			return err
		}
		return tx.Commit()
	})
	return out, etag, err
}

func normalizeWAFExclusionInput(in wafexclusion.Exclusion) (wafexclusion.Exclusion, error) {
	out := wafexclusion.Exclusion{
		Origin:    wafexclusion.OriginCenter,
		Path:      wafexclusion.NormalizePath(in.Path),
		PathMatch: strings.TrimSpace(in.PathMatch),
		ExpiresAt: in.ExpiresAt.UTC().Truncate(time.Second),
		Reason:    strings.TrimSpace(in.Reason),
	}
	out.Host, out.Scheme = wafexclusion.NormalizeHostScope(in.Host, in.Scheme)
	if out.PathMatch == "" {
		out.PathMatch = wafexclusion.PathExact
	}
	for _, target := range in.Targets {
		target.Variable = strings.TrimSpace(target.Variable)
		out.Targets = append(out.Targets, target)
	}
	if in.ExpiresAt.IsZero() {
		out.ExpiresAt = time.Time{}
	}
	err := wafexclusion.CheckExpiry(out.ExpiresAt, time.Now())
	if err == nil {
		// The document gives the ID later.
		checked := out
		checked.CenterID = 1
		err = checked.Validate()
	}
	if err == nil && out.PathMatch == wafexclusion.PathPrefix {
		err = fmt.Errorf("path_match must be %s or %s", wafexclusion.PathExact, wafexclusion.PathSubtree)
	}
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrWAFExclusionInvalid, err)
	}
	return out, nil
}

func CreateWAFExclusion(ctx context.Context, expectedETag string, in wafexclusion.Exclusion, devices []string, actor string) (WAFExclusionRecord, string, error) {
	exclusion, err := normalizeWAFExclusionInput(in)
	if err != nil {
		return WAFExclusionRecord{}, "", err
	}
	return changeWAFExclusions(ctx, expectedETag, func(tx *sql.Tx, driver string, doc *wafExclusionDocument) (WAFExclusionRecord, error) {
		for _, record := range doc.Exclusions {
			if record.SameEffect(exclusion) {
				return WAFExclusionRecord{}, fmt.Errorf("%w: exclusion %d is the same; add the devices there", ErrWAFExclusionInvalid, record.CenterID)
			}
		}
		if err := checkWAFExclusionDevicesTx(ctx, tx, driver, devices); err != nil {
			return WAFExclusionRecord{}, err
		}
		exclusion.CenterID = doc.NextID
		exclusion.CreatedAt = time.Now().UTC().Truncate(time.Second)
		exclusion.CreatedBy = clampString(actor, 191)
		record := WAFExclusionRecord{Exclusion: exclusion, Devices: append([]string{}, devices...)}
		doc.NextID++
		doc.Exclusions = append(doc.Exclusions, record)
		return record, nil
	})
}

// WAFExclusionChange holds what an operator changes. A nil field stays as it is.
type WAFExclusionChange struct {
	ExpiresAt *time.Time
	PathMatch *string
	Devices   *[]string
	Reason    *string
}

func UpdateWAFExclusion(ctx context.Context, expectedETag string, id int, in WAFExclusionChange, actor string) (WAFExclusionRecord, string, error) {
	return changeWAFExclusions(ctx, expectedETag, func(tx *sql.Tx, driver string, doc *wafExclusionDocument) (WAFExclusionRecord, error) {
		i := slices.IndexFunc(doc.Exclusions, func(record WAFExclusionRecord) bool { return record.CenterID == id })
		if i < 0 {
			return WAFExclusionRecord{}, ErrWAFExclusionNotFound
		}
		record := doc.Exclusions[i]
		if in.ExpiresAt != nil {
			if err := wafexclusion.CheckExpiry(*in.ExpiresAt, time.Now()); err != nil {
				return record, fmt.Errorf("%w: %v", ErrWAFExclusionInvalid, err)
			}
			record.ExpiresAt = time.Time{}
			if !in.ExpiresAt.IsZero() {
				record.ExpiresAt = in.ExpiresAt.UTC().Truncate(time.Second)
			}
		}
		if in.PathMatch != nil {
			record.PathMatch = *in.PathMatch
			for _, other := range doc.Exclusions {
				if other.CenterID != id && other.SameEffect(record.Exclusion) {
					return record, fmt.Errorf("%w: exclusion %d has this scope already", ErrWAFExclusionInvalid, other.CenterID)
				}
			}
		}
		if in.Reason != nil {
			record.Reason = strings.TrimSpace(*in.Reason)
		}
		if in.Devices != nil {
			// A device that has the exclusion already may be archived by now.
			added := slices.DeleteFunc(slices.Clone(*in.Devices), func(deviceID string) bool { return slices.Contains(record.Devices, deviceID) })
			if err := checkWAFExclusionDevicesTx(ctx, tx, driver, added); err != nil {
				return record, err
			}
			record.Devices = append([]string{}, *in.Devices...)
		}
		record.UpdatedAt = time.Now().UTC().Truncate(time.Second)
		record.UpdatedBy = clampString(actor, 191)
		doc.Exclusions[i] = record
		return record, nil
	})
}

func DeleteWAFExclusion(ctx context.Context, expectedETag string, id int) (WAFExclusionRecord, string, error) {
	return changeWAFExclusions(ctx, expectedETag, func(_ *sql.Tx, _ string, doc *wafExclusionDocument) (WAFExclusionRecord, error) {
		i := slices.IndexFunc(doc.Exclusions, func(record WAFExclusionRecord) bool { return record.CenterID == id })
		if i < 0 {
			return WAFExclusionRecord{}, ErrWAFExclusionNotFound
		}
		record := doc.Exclusions[i]
		doc.Exclusions = slices.Delete(doc.Exclusions, i, i+1)
		return record, nil
	})
}

// checkWAFExclusionDevicesTx refuses a device that would not get the exclusion.
func checkWAFExclusionDevicesTx(ctx context.Context, tx *sql.Tx, driver string, devices []string) error {
	for _, deviceID := range devices {
		if !deviceIDPattern.MatchString(deviceID) {
			return fmt.Errorf("%w: device_id is not valid", ErrWAFExclusionInvalid)
		}
		var device DeviceRecord
		err := loadDeviceByIDTx(ctx, tx, driver, deviceID, &device)
		if errors.Is(err, ErrDeviceStatusNotFound) || err == nil && (device.Status != DeviceStatusApproved || device.DeviceID != deviceID) {
			return fmt.Errorf("%w: device %s is not approved", ErrWAFExclusionInvalid, deviceID)
		}
		if err != nil {
			return err
		}
		if report, err := currentWAFExclusionReportTx(ctx, tx, driver, deviceID, device.ConfigSnapshotRevision); err != nil {
			return err
		} else if !report.Supported {
			return fmt.Errorf("%w: device %s has not reported its exclusions; its Gateway needs an update", ErrWAFExclusionInvalid, deviceID)
		}
	}
	return nil
}

func wafExclusionStateBlobKey(deviceID string) string {
	sum := sha256.Sum256([]byte(deviceID))
	return wafExclusionStateBlobPrefix + hex.EncodeToString(sum[:])
}

func loadWAFExclusionReportTx(ctx context.Context, q queryer, driver, deviceID string) (wafExclusionDeviceReport, bool, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT raw_text FROM config_blobs WHERE config_key = `+placeholder(driver, 1), wafExclusionStateBlobKey(deviceID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return wafExclusionDeviceReport{}, false, nil
	}
	if err != nil {
		return wafExclusionDeviceReport{}, false, err
	}
	var report wafExclusionDeviceReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return wafExclusionDeviceReport{}, false, fmt.Errorf("WAF exclusions of device %s: %w", deviceID, err)
	}
	return report, true, nil
}

// currentWAFExclusionReportTx returns what the last snapshot of the device says about its
// exclusions. The list would otherwise have to read the snapshot of every device.
func currentWAFExclusionReportTx(ctx context.Context, tx *sql.Tx, driver, deviceID, snapshotRevision string) (wafExclusionDeviceReport, error) {
	report, stored, err := loadWAFExclusionReportTx(ctx, tx, driver, deviceID)
	if err != nil || snapshotRevision == "" || stored && report.SnapshotRevision == snapshotRevision {
		return report, err
	}
	var payload string
	var createdAtUnix int64
	err = tx.QueryRowContext(ctx, `
SELECT payload_json, created_at_unix
  FROM center_device_config_snapshots
 WHERE device_id = `+placeholder(driver, 1)+`
   AND revision = `+placeholder(driver, 2), deviceID, snapshotRevision).Scan(&payload, &createdAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return report, nil
	}
	if err != nil {
		return report, err
	}
	return storeWAFExclusionReportTx(ctx, tx, driver, deviceID, snapshotRevision, []byte(payload), createdAtUnix)
}

func storeWAFExclusionReportTx(ctx context.Context, tx *sql.Tx, driver, deviceID, snapshotRevision string, payload []byte, receivedAtUnix int64) (wafExclusionDeviceReport, error) {
	report := newWAFExclusionReport(payload)
	report.DeviceID, report.SnapshotRevision, report.ReportedAtUnix = deviceID, snapshotRevision, receivedAtUnix
	raw, err := json.Marshal(report)
	if err != nil {
		return report, err
	}
	// Reading first keeps MySQL from locking a gap, on which the first snapshots of two
	// devices would wait for each other.
	_, stored, err := loadWAFExclusionReportTx(ctx, tx, driver, deviceID)
	if err != nil {
		return report, err
	}
	now := time.Now().UTC()
	etag, updatedAt := wafexclusion.CenterSetRevision(raw), now.Format(time.RFC3339Nano)
	if stored {
		_, err = tx.ExecContext(ctx, `
UPDATE config_blobs
   SET raw_text = `+placeholder(driver, 1)+`,
       etag = `+placeholder(driver, 2)+`,
       updated_at_unix = `+placeholder(driver, 3)+`,
       updated_at = `+placeholder(driver, 4)+`
 WHERE config_key = `+placeholder(driver, 5), string(raw), etag, now.Unix(), updatedAt, wafExclusionStateBlobKey(deviceID))
		return report, err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO config_blobs (config_key, raw_text, etag, updated_at_unix, updated_at)
VALUES (`+placeholders(driver, 5, 1)+`)`, wafExclusionStateBlobKey(deviceID), string(raw), etag, now.Unix(), updatedAt)
	return report, err
}

// newWAFExclusionReport reads what a Gateway wrote. A text that is not valid is an error of
// that Gateway and must not stop the storage of its snapshot.
func newWAFExclusionReport(payload []byte) wafExclusionDeviceReport {
	snapshot, found, err := parseWAFExclusionSnapshot(payload)
	report := wafExclusionDeviceReport{Supported: found}
	if err != nil {
		report.Error = clampString(err.Error(), maxWAFExclusionStateErrBytes)
		return report
	}
	report.CenterRevision = snapshot.CenterRevision
	report.CenterCount = max(snapshot.CenterCount, 0)
	report.LocalCount = max(snapshot.Count-snapshot.CenterCount, 0)
	if snapshot.CenterError != nil {
		report.ErrorRevision = snapshot.CenterError.Revision
		report.Error = clampString(snapshot.CenterError.Message, maxWAFExclusionStateErrBytes)
	}
	return report
}

func deleteWAFExclusionReportTx(ctx context.Context, tx *sql.Tx, driver, deviceID string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM config_blobs WHERE config_key = `+placeholder(driver, 1), wafExclusionStateBlobKey(deviceID))
	return err
}

// parseWAFExclusionSnapshot reports in found whether the Gateway knows exclusions at all.
func parseWAFExclusionSnapshot(payload []byte) (out wafExclusionSnapshot, found bool, err error) {
	var snapshot edgeconfigsnapshot.Payload
	if err := json.Unmarshal(payload, &snapshot); err != nil {
		return wafExclusionSnapshot{}, false, errors.New("the snapshot of the Gateway cannot be read")
	}
	domain, ok := snapshot.Domains[wafExclusionsSnapshotDomain]
	if !ok {
		return wafExclusionSnapshot{}, false, nil
	}
	if domain.Error != "" {
		return wafExclusionSnapshot{}, true, errors.New(domain.Error)
	}
	if err := json.Unmarshal(domain.Raw, &out); err != nil {
		return wafExclusionSnapshot{}, true, errors.New("the exclusions in the snapshot of the Gateway cannot be read")
	}
	revisions := []string{out.CenterRevision}
	if out.CenterError != nil {
		revisions = append(revisions, out.CenterError.Revision)
	}
	for _, revision := range revisions {
		if revision != "" && !hex64Pattern.MatchString(revision) {
			return wafExclusionSnapshot{}, true, errors.New("a revision in the snapshot of the Gateway is not valid")
		}
	}
	return out, true, nil
}

// ListWAFExclusions returns the list with the state of every approved device.
func ListWAFExclusions(ctx context.Context) (WAFExclusionsView, error) {
	view := WAFExclusionsView{Exclusions: []WAFExclusionRecord{}, Devices: []WAFExclusionDeviceState{}}
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		index, err := loadWAFExclusionIndex(ctx, db, driver)
		if err != nil {
			return err
		}
		view.ETag = index.etag
		view.Exclusions = append(view.Exclusions, index.doc.Exclusions...)
		reports, err := loadWAFExclusionReports(ctx, db, driver)
		if err != nil {
			return err
		}
		devices, err := approvedDeviceSnapshots(ctx, db, driver)
		if err != nil {
			return err
		}
		for _, device := range devices {
			set, err := index.setForDevice(device.deviceID)
			if err != nil {
				return err
			}
			report := reports[device.deviceID]
			if report.SnapshotRevision != device.snapshotRevision {
				if report, err = readWAFExclusionReport(ctx, db, driver, device.deviceID, device.snapshotRevision); err != nil {
					return err
				}
			}
			view.Devices = append(view.Devices, wafExclusionDeviceState(device.deviceID, set, report))
		}
		return nil
	})
	return view, err
}

func readWAFExclusionReport(ctx context.Context, db *sql.DB, driver, deviceID, snapshotRevision string) (wafExclusionDeviceReport, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return wafExclusionDeviceReport{}, err
	}
	defer tx.Rollback()
	report, err := currentWAFExclusionReportTx(ctx, tx, driver, deviceID, snapshotRevision)
	if isUniqueConstraintError(err) {
		return report, nil // stored by another request in between
	}
	if err != nil {
		return report, err
	}
	return report, tx.Commit()
}

func wafExclusionDeviceState(deviceID string, set WAFExclusionSet, report wafExclusionDeviceReport) WAFExclusionDeviceState {
	state := WAFExclusionDeviceState{
		DeviceID:       deviceID,
		State:          WAFExclusionStatePending,
		DesiredCount:   set.Count,
		LocalCount:     report.LocalCount,
		ReportedAtUnix: report.ReportedAtUnix,
	}
	switch {
	case !report.Supported:
		state.State = WAFExclusionStateUnsupported
	case report.Error != "" && (report.ErrorRevision == "" || report.ErrorRevision == set.Revision):
		state.State, state.Error = WAFExclusionStateFailed, report.Error
	case report.CenterCount == set.Count && (report.CenterRevision == set.Revision || set.Count == 0):
		state.State = WAFExclusionStateApplied
	}
	return state
}

func loadWAFExclusionReports(ctx context.Context, q queryerWithRows, driver string) (map[string]wafExclusionDeviceReport, error) {
	rows, err := q.QueryContext(ctx, `SELECT raw_text FROM config_blobs WHERE config_key LIKE `+placeholder(driver, 1), wafExclusionStateBlobPrefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reports := map[string]wafExclusionDeviceReport{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var report wafExclusionDeviceReport
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			return nil, fmt.Errorf("WAF exclusions of a device: %w", err)
		}
		reports[report.DeviceID] = report
	}
	return reports, rows.Err()
}

type approvedDeviceSnapshot struct{ deviceID, snapshotRevision string }

func approvedDeviceSnapshots(ctx context.Context, q queryerWithRows, driver string) ([]approvedDeviceSnapshot, error) {
	rows, err := q.QueryContext(ctx, `SELECT device_id, config_snapshot_revision FROM center_devices WHERE status = `+placeholder(driver, 1)+` ORDER BY device_id`, DeviceStatusApproved)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []approvedDeviceSnapshot
	for rows.Next() {
		var device approvedDeviceSnapshot
		if err := rows.Scan(&device.deviceID, &device.snapshotRevision); err != nil {
			return nil, err
		}
		devices = append(devices, device)
	}
	return devices, rows.Err()
}

// WAFExclusionSetForDevice returns the set that the Gateway should have.
func WAFExclusionSetForDevice(ctx context.Context, deviceID string) (WAFExclusionSet, error) {
	var set WAFExclusionSet
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		index, err := loadWAFExclusionIndex(ctx, db, driver)
		if err != nil {
			return err
		}
		set, err = index.setForDevice(deviceID)
		return err
	})
	return set, err
}

// ReportedWAFExclusions returns the exclusions that the Gateway had in its last snapshot.
func ReportedWAFExclusions(ctx context.Context, deviceID string) ([]wafexclusion.Exclusion, bool, error) {
	record, err := LoadLatestDeviceConfigSnapshot(ctx, deviceID)
	if err != nil {
		return nil, false, err
	}
	snapshot, found, err := parseWAFExclusionSnapshot(record.PayloadJSON)
	if err != nil || !found {
		return nil, false, err
	}
	return snapshot.Exclusions, snapshot.Omitted, nil
}
