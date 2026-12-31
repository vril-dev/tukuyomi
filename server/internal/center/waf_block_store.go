package center

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"tukuyomi/internal/wafblocks"
)

// Center keeps the last report of the WAF blocks of each device in config_blobs. The
// request of an operator for a new one is a row of its own, because every status of the
// device reads both without the text.
const (
	wafBlocksBlobPrefix       = "center_waf_blocks:"
	wafBlocksRequestPrefix    = "center_waf_blocks_request:"
	wafBlocksRequestedForSecs = int64(15 * 60)
)

// ErrWAFBlocksInvalid is the error of a report that cannot be stored.
var ErrWAFBlocksInvalid = errors.New("invalid WAF blocks")

// WAFBlocksStatus is what a Gateway learns with its status. Revision is empty when Center
// has no report of it.
type WAFBlocksStatus struct {
	Revision  string `json:"revision"`
	Requested bool   `json:"requested"`
}

// WAFBlocksView is the last report of a device. ReceivedAtUnix is 0 without one, and
// RequestedAtUnix is 0 when no request is open.
type WAFBlocksView struct {
	wafblocks.Report
	DeviceID string `json:"device_id"`
	// CanWrite is false for a user who can only read.
	CanWrite bool `json:"can_write"`
	// Supported is false for a Gateway that needs an update.
	Supported       bool  `json:"supported"`
	ReceivedAtUnix  int64 `json:"received_at_unix"`
	RequestedAtUnix int64 `json:"requested_at_unix"`
}

func wafBlocksKeys(deviceID string) (report, request string) {
	sum := sha256.Sum256([]byte(deviceID))
	hash := hex.EncodeToString(sum[:])
	return wafBlocksBlobPrefix + hash, wafBlocksRequestPrefix + hash
}

type wafBlocksRow struct {
	found     bool
	revision  string
	updatedAt int64
}

// loadWAFBlocksRows reads the state of the report and of the request.
func loadWAFBlocksRows(ctx context.Context, q queryerWithRows, driver, deviceID string) (report, request wafBlocksRow, err error) {
	reportKey, requestKey := wafBlocksKeys(deviceID)
	rows, err := q.QueryContext(ctx, `SELECT config_key, etag, updated_at_unix FROM config_blobs WHERE config_key IN (`+placeholders(driver, 2, 1)+`)`, reportKey, requestKey)
	if err != nil {
		return report, request, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		row := wafBlocksRow{found: true}
		if err := rows.Scan(&key, &row.revision, &row.updatedAt); err != nil {
			return report, request, err
		}
		if key == reportKey {
			report = row
		} else {
			request = row
		}
	}
	return report, request, rows.Err()
}

// open reports whether the Gateway still has to answer the request. One that is offline
// for longer does not surprise the operator with it later.
func (r wafBlocksRow) open(now time.Time) bool {
	return r.found && now.Unix()-r.updatedAt < wafBlocksRequestedForSecs
}

func WAFBlocksStatusForDevice(ctx context.Context, deviceID string) (WAFBlocksStatus, error) {
	var status WAFBlocksStatus
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		report, request, err := loadWAFBlocksRows(ctx, db, driver, deviceID)
		status = WAFBlocksStatus{Revision: report.revision, Requested: request.open(time.Now())}
		return err
	})
	return status, err
}

// StoreWAFBlocks puts the report in place of the last one and closes the request.
func StoreWAFBlocks(ctx context.Context, deviceID string, raw []byte) (string, error) {
	report, err := wafblocks.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrWAFBlocksInvalid, err)
	}
	revision := wafblocks.Revision(raw)
	reportKey, requestKey := wafBlocksKeys(deviceID)
	err = withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// The device can have been archived since the signature was checked.
		var device DeviceRecord
		if err := loadDeviceForUpdateTx(ctx, tx, driver, deviceID, &device); err != nil {
			return err
		}
		if device.Status != DeviceStatusApproved {
			return ErrDeviceStatusNotFound
		}
		stored, request, err := loadWAFBlocksRows(ctx, tx, driver, deviceID)
		if err != nil {
			return err
		}
		if err := writeConfigBlobTx(ctx, tx, driver, reportKey, string(raw), revision, stored.found); err != nil {
			return err
		}
		if request.found {
			if err := deleteConfigBlobTx(ctx, tx, driver, requestKey); err != nil {
				return err
			}
		}
		if !report.Enabled {
			// A proposal holds a block too.
			if err := deleteConfigBlobTx(ctx, tx, driver, fpTunerTaskKey(deviceID)); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	return revision, err
}

// RequestWAFBlocks makes the Gateway send its blocks with its next status.
func RequestWAFBlocks(ctx context.Context, deviceID string) error {
	_, requestKey := wafBlocksKeys(deviceID)
	return withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var device DeviceRecord
		if err := loadDeviceForUpdateTx(ctx, tx, driver, deviceID, &device); err != nil {
			return err
		}
		if device.Status != DeviceStatusApproved {
			return fmt.Errorf("%w: device %s is not approved", ErrWAFBlocksInvalid, deviceID)
		}
		report, err := currentWAFExclusionReportTx(ctx, tx, driver, deviceID, device.ConfigSnapshotRevision)
		if err != nil {
			return err
		}
		if !report.Supported {
			return fmt.Errorf("%w: the Gateway of device %s needs an update", ErrWAFBlocksInvalid, deviceID)
		}
		_, request, err := loadWAFBlocksRows(ctx, tx, driver, deviceID)
		if err != nil {
			return err
		}
		if err := writeConfigBlobTx(ctx, tx, driver, requestKey, "{}", "", request.found); err != nil {
			if isUniqueConstraintError(err) {
				return nil // another operator asked at the same moment
			}
			return err
		}
		return tx.Commit()
	})
}

func LoadWAFBlocks(ctx context.Context, deviceID string) (WAFBlocksView, error) {
	view := WAFBlocksView{Report: wafblocks.Disabled(), DeviceID: deviceID}
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var device DeviceRecord
		if err := loadDeviceByIDTx(ctx, tx, driver, deviceID, &device); err != nil {
			return err
		}
		exclusions, err := currentWAFExclusionReportTx(ctx, tx, driver, deviceID, device.ConfigSnapshotRevision)
		if err != nil {
			return err
		}
		view.Supported = exclusions.Supported
		stored, request, err := loadWAFBlocksRows(ctx, tx, driver, deviceID)
		if err != nil {
			return err
		}
		if request.open(time.Now()) {
			view.RequestedAtUnix = request.updatedAt
		}
		if stored.found {
			if view.Report, err = loadWAFBlocksReportTx(ctx, tx, driver, deviceID); err != nil {
				return err
			}
			view.ReceivedAtUnix = stored.updatedAt
		}
		return tx.Commit()
	})
	return view, err
}

// loadWAFBlocksReportTx returns an empty report for a device that has sent none.
func loadWAFBlocksReportTx(ctx context.Context, tx *sql.Tx, driver, deviceID string) (wafblocks.Report, error) {
	reportKey, _ := wafBlocksKeys(deviceID)
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT raw_text FROM config_blobs WHERE config_key = `+placeholder(driver, 1), reportKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return wafblocks.Disabled(), nil
	}
	if err != nil {
		return wafblocks.Report{}, err
	}
	report, err := wafblocks.Parse([]byte(raw))
	if err != nil {
		return wafblocks.Report{}, fmt.Errorf("WAF blocks of device %s: %w", deviceID, err)
	}
	return report, nil
}

func deleteWAFBlocksTx(ctx context.Context, tx *sql.Tx, driver, deviceID string) error {
	reportKey, requestKey := wafBlocksKeys(deviceID)
	if err := deleteConfigBlobTx(ctx, tx, driver, reportKey); err != nil {
		return err
	}
	if err := deleteConfigBlobTx(ctx, tx, driver, requestKey); err != nil {
		return err
	}
	return deleteConfigBlobTx(ctx, tx, driver, fpTunerTaskKey(deviceID))
}

// writeConfigBlobTx stores the text. The caller has read whether there is one already:
// that keeps MySQL from locking a gap, on which two first texts would wait for each other.
func writeConfigBlobTx(ctx context.Context, tx *sql.Tx, driver, key, raw, etag string, stored bool) error {
	now := time.Now().UTC()
	updatedAt := now.Format(time.RFC3339Nano)
	if stored {
		_, err := tx.ExecContext(ctx, `
UPDATE config_blobs
   SET raw_text = `+placeholder(driver, 1)+`,
       etag = `+placeholder(driver, 2)+`,
       updated_at_unix = `+placeholder(driver, 3)+`,
       updated_at = `+placeholder(driver, 4)+`
 WHERE config_key = `+placeholder(driver, 5), raw, etag, now.Unix(), updatedAt, key)
		return err
	}
	_, err := tx.ExecContext(ctx, `
INSERT INTO config_blobs (config_key, raw_text, etag, updated_at_unix, updated_at)
VALUES (`+placeholders(driver, 5, 1)+`)`, key, raw, etag, now.Unix(), updatedAt)
	return err
}

// deleteConfigBlobTx looks for the row first, for the same reason.
func deleteConfigBlobTx(ctx context.Context, tx *sql.Tx, driver, key string) error {
	var found int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM config_blobs WHERE config_key = `+placeholder(driver, 1), key).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM config_blobs WHERE config_key = `+placeholder(driver, 1), key)
	return err
}
