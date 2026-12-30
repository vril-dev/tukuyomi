package center

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// maxDeviceConfigSnapshots is the number of config snapshots that Center keeps
// for one device.
const maxDeviceConfigSnapshots = 50

// maxReportedWAFRuleBundles is the number of rule bundles that Center keeps from
// the reports of one device. No screen lists them, and only the current one is
// the base of a deployment.
const maxReportedWAFRuleBundles = 10

var (
	ErrStoredItemNotFound = errors.New("stored item not found")
	ErrStoredItemInUse    = errors.New("stored item is in use")
)

type centerExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// pruneDeviceConfigSnapshotsTx keeps the newest snapshots of a device and the
// one that Center shows as current.
func pruneDeviceConfigSnapshotsTx(ctx context.Context, q centerExecer, driver, deviceID string) error {
	_, err := q.ExecContext(ctx, `
DELETE FROM center_device_config_snapshots
 WHERE device_id = `+placeholder(driver, 1)+`
   AND snapshot_id NOT IN (
       SELECT snapshot_id FROM (
           SELECT snapshot_id FROM center_device_config_snapshots
            WHERE device_id = `+placeholder(driver, 2)+`
            ORDER BY created_at_unix DESC, snapshot_id DESC
            LIMIT `+strconv.Itoa(maxDeviceConfigSnapshots)+`
       ) newest
   )
   AND revision NOT IN (
       SELECT config_snapshot_revision FROM center_devices WHERE device_id = `+placeholder(driver, 3)+`
   )`, deviceID, deviceID, deviceID)
	return err
}

// pruneReportedWAFRuleBundlesTx keeps the newest rule bundles that a device
// reported, the one it runs, and those that a deployment refers to.
func pruneReportedWAFRuleBundlesTx(ctx context.Context, tx *sql.Tx, driver, deviceID string) error {
	unused := ""
	for _, table := range []string{"center_device_waf_rule_assignments", "center_device_waf_rule_apply_history", "center_openapi_rule_set_deployments"} {
		unused += `
   AND NOT EXISTS (SELECT 1 FROM ` + table + ` r WHERE r.device_id = b.device_id AND r.bundle_revision = b.bundle_revision)`
	}
	rows, err := tx.QueryContext(ctx, `
SELECT b.bundle_revision FROM center_rule_artifact_bundles b
 WHERE b.device_id = `+placeholder(driver, 1)+`
   AND b.source = '`+RuleArtifactBundleSourceGateway+`'`+unused+`
 ORDER BY b.created_at_unix DESC, b.bundle_id DESC`, deviceID)
	if err != nil {
		return err
	}
	revisions, err := scanStrings(rows)
	if err != nil || len(revisions) <= maxReportedWAFRuleBundles {
		return err
	}
	current, _, err := latestWAFRuleSnapshotTx(ctx, tx, driver, deviceID)
	if err != nil {
		return err
	}
	for _, revision := range revisions[maxReportedWAFRuleBundles:] {
		if revision == current.BundleRevision {
			continue
		}
		for _, table := range []string{"center_rule_artifact_files", "center_rule_artifact_bundles"} {
			if _, err := tx.ExecContext(ctx, `
DELETE FROM `+table+`
 WHERE device_id = `+placeholder(driver, 1)+`
   AND bundle_revision = `+placeholder(driver, 2), deviceID, revision); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanStrings(rows *sql.Rows) ([]string, error) {
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, value)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// PruneDeviceRecords applies the limits to every device. New records apply them
// to their own device, so this is for the devices that no longer send any.
func PruneDeviceRecords(ctx context.Context) error {
	return withCenterDB(ctx, func(db *sql.DB, driver string) error {
		over := func(from string, limit int) ([]string, error) {
			rows, err := db.QueryContext(ctx, `
SELECT device_id FROM `+from+`
 GROUP BY device_id
HAVING COUNT(*) > `+strconv.Itoa(limit))
			if err != nil {
				return nil, err
			}
			return scanStrings(rows)
		}
		deviceIDs, err := over("center_device_config_snapshots", maxDeviceConfigSnapshots)
		if err != nil {
			return err
		}
		for _, deviceID := range deviceIDs {
			if err := pruneDeviceConfigSnapshotsTx(ctx, db, driver, deviceID); err != nil {
				return err
			}
		}
		deviceIDs, err = over("center_rule_artifact_bundles WHERE source = '"+RuleArtifactBundleSourceGateway+"'", maxReportedWAFRuleBundles)
		if err != nil {
			return err
		}
		for _, deviceID := range deviceIDs {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if err := pruneReportedWAFRuleBundlesTx(ctx, tx, driver, deviceID); err != nil {
				_ = tx.Rollback()
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
		return nil
	})
}

// storedItem says how to delete one item. Every query takes args. An item is in
// use when one of the inUse queries counts a row.
type storedItem struct {
	args    []any
	inUse   []string
	history []string
	delete  string
}

func deleteStoredItem(ctx context.Context, build func(driver string) storedItem) error {
	return withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		item := build(driver)
		for _, query := range item.inUse {
			var users int
			if err := tx.QueryRowContext(ctx, query, item.args...).Scan(&users); err != nil {
				return err
			}
			if users > 0 {
				return ErrStoredItemInUse
			}
		}
		for _, query := range item.history {
			if _, err := tx.ExecContext(ctx, query, item.args...); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, item.delete, item.args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrStoredItemNotFound
		}
		return tx.Commit()
	})
}

// DeleteDeviceConfigSnapshot deletes a snapshot that is not the current one.
func DeleteDeviceConfigSnapshot(ctx context.Context, deviceID, revision string) error {
	return deleteStoredItem(ctx, func(driver string) storedItem {
		where := ` WHERE device_id = ` + placeholder(driver, 1)
		return storedItem{
			args:   []any{deviceID, revision},
			inUse:  []string{`SELECT COUNT(*) FROM center_devices` + where + ` AND config_snapshot_revision = ` + placeholder(driver, 2)},
			delete: `DELETE FROM center_device_config_snapshots` + where + ` AND revision = ` + placeholder(driver, 2),
		}
	})
}

// DeleteProxyRuleBundle deletes a bundle and its line in the history. The bundle
// that is assigned, or that the device applied last, stays.
func DeleteProxyRuleBundle(ctx context.Context, deviceID, revision string) error {
	return deleteStoredItem(ctx, func(driver string) storedItem {
		where := ` WHERE device_id = ` + placeholder(driver, 1)
		bundle := where + ` AND bundle_revision = ` + placeholder(driver, 2)
		return storedItem{
			args: []any{deviceID, revision},
			inUse: []string{
				`SELECT COUNT(*) FROM center_device_proxy_rule_assignments` + bundle,
				`SELECT COUNT(*) FROM center_device_proxy_rule_apply_status` + where + ` AND desired_bundle_revision = ` + placeholder(driver, 2),
			},
			history: []string{`DELETE FROM center_device_proxy_rule_apply_history` + bundle},
			delete:  `DELETE FROM center_proxy_rule_bundles` + bundle,
		}
	})
}

// DeleteWAFRuleBundle deletes a bundle, its files and its line in the history.
// The bundle that is assigned, that the device runs, or that an OpenAPI rule set
// was deployed with, stays.
func DeleteWAFRuleBundle(ctx context.Context, deviceID, revision string) error {
	var current WAFRuleSnapshotRecord
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		var err error
		current, _, err = latestWAFRuleSnapshotTx(ctx, db, driver, deviceID)
		return err
	})
	if err != nil {
		return err
	}
	if current.BundleRevision == revision {
		return ErrStoredItemInUse
	}
	return deleteStoredItem(ctx, func(driver string) storedItem {
		where := ` WHERE device_id = ` + placeholder(driver, 1)
		bundle := where + ` AND bundle_revision = ` + placeholder(driver, 2)
		return storedItem{
			args: []any{deviceID, revision},
			inUse: []string{
				`SELECT COUNT(*) FROM center_device_waf_rule_assignments` + bundle,
				`SELECT COUNT(*) FROM center_device_waf_rule_apply_status` + where + ` AND local_bundle_revision = ` + placeholder(driver, 2),
				`SELECT COUNT(*) FROM center_openapi_rule_set_deployments` + bundle,
			},
			history: []string{
				`DELETE FROM center_device_waf_rule_apply_history` + bundle,
				`DELETE FROM center_rule_artifact_files` + bundle,
			},
			delete: `DELETE FROM center_rule_artifact_bundles` + bundle,
		}
	})
}

// DeleteAppDeployPackage deletes a package and its file. A package that a device
// was asked to deploy, or runs, stays. The deployment history keeps its text.
func DeleteAppDeployPackage(ctx context.Context, deviceID, revision string) error {
	appDeployPackageStoreMu.Lock()
	defer appDeployPackageStoreMu.Unlock()

	err := deleteStoredItem(ctx, func(driver string) storedItem {
		owner := ` WHERE device_id = ` + placeholder(driver, 1)
		return storedItem{
			args: []any{deviceID, revision},
			inUse: []string{
				`SELECT COUNT(*) FROM center_device_app_deploy_requests` + owner + ` AND package_revision = ` + placeholder(driver, 2),
				`SELECT COUNT(*) FROM center_device_app_deploy_requests` + owner + ` AND base_package_revision = ` + placeholder(driver, 2),
				`SELECT COUNT(*) FROM center_device_app_deploy_apply_status` + owner + ` AND local_package_revision = ` + placeholder(driver, 2),
			},
			history: []string{`
DELETE FROM center_app_deploy_package_files
 WHERE package_revision IN (
       SELECT package_revision FROM center_app_deploy_packages` + owner + ` AND package_revision = ` + placeholder(driver, 2) + `)`},
			delete: `DELETE FROM center_app_deploy_packages` + owner + ` AND package_revision = ` + placeholder(driver, 2),
		}
	})
	if err == nil {
		removeCenterPayloadFile(centerPayloadAppDeploy, revision, centerPayloadAppDeployExt)
	}
	return err
}

// DeleteRuntimeArtifact deletes a runtime artifact and its file. An artifact that
// is assigned to a device stays. A device that has installed it keeps it.
func DeleteRuntimeArtifact(ctx context.Context, revision string) error {
	runtimeArtifactStoreMu.Lock()
	defer runtimeArtifactStoreMu.Unlock()

	err := deleteStoredItem(ctx, func(driver string) storedItem {
		return storedItem{
			args:    []any{revision},
			inUse:   []string{`SELECT COUNT(*) FROM center_device_runtime_assignments WHERE desired_artifact_revision = ` + placeholder(driver, 1)},
			history: []string{`DELETE FROM center_runtime_artifact_files WHERE artifact_revision = ` + placeholder(driver, 1)},
			delete:  `DELETE FROM center_runtime_artifacts WHERE artifact_revision = ` + placeholder(driver, 1),
		}
	})
	if err == nil {
		removeCenterPayloadFile(centerPayloadRuntimeArtifacts, revision, centerPayloadRuntimeArtifactExt)
	}
	return err
}

func postCenterDeviceItemDelete(remove func(ctx context.Context, deviceID, revision string) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		deviceID, ok := parseDeviceIDParam(c)
		if !ok {
			return
		}
		revision, ok := parseConfigRevisionParam(c)
		if !ok {
			return
		}
		respondStoredItemDelete(c, remove(c.Request.Context(), deviceID, revision))
	}
}

func postCenterRuntimeArtifactDelete(c *gin.Context) {
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	respondStoredItemDelete(c, DeleteRuntimeArtifact(c.Request.Context(), revision))
}

func respondStoredItemDelete(c *gin.Context, err error) {
	switch {
	case err == nil:
		log.Printf("[CENTER][DELETE] %s revision=%s by %s", strings.TrimSuffix(c.FullPath(), "/:revision/delete"), c.Param("revision"), centerAdminActor(c))
		c.JSON(http.StatusOK, gin.H{"deleted": true})
	case errors.Is(err, ErrStoredItemNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	case errors.Is(err, ErrStoredItemInUse):
		c.JSON(http.StatusConflict, gin.H{"error": "in use by a device; it cannot be deleted"})
	default:
		log.Printf("[CENTER][DELETE][ERROR] %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete"})
	}
}
