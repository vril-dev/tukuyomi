package center

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/handler"
)

func (s *openAPITestServer) deleteItem(path string, want int) {
	s.t.Helper()
	if rec := s.do(http.MethodPost, "/center-api"+path+"/delete", "{}", "application/json"); rec.Code != want {
		s.t.Fatalf("delete %s: status=%d want %d body=%s", path, rec.Code, want, rec.Body.String())
	}
}

func countRowsForTest(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		if len(args) == 1 {
			query += placeholder(driver, 1)
		}
		return db.QueryRowContext(context.Background(), query, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeviceConfigSnapshotsKeepTheNewestAndTheCurrentOne(t *testing.T) {
	s := newOpenAPITestServer(t)
	other := signedEnrollmentFixtureForTest(t, "other-device", "key-1", "nonce-other", time.Now().UTC())
	insertDeviceForUploadTest(t, other, DeviceStatusApproved)
	store := func(deviceID string, at int64) string {
		t.Helper()
		builder := edgeconfigsnapshot.New(deviceID, "key-1", "test-build", "go-test")
		builder.AddValueDomain("proxy", fmt.Sprintf("etag-%d", at), map[string]any{"at": at})
		snapshot, err := builder.Build()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
			DeviceID: deviceID, Revision: snapshot.Revision, PayloadHash: snapshot.PayloadHash, PayloadJSON: snapshot.PayloadRaw, ReceivedAtUnix: at,
		}); err != nil {
			t.Fatal(err)
		}
		return snapshot.Revision
	}
	count := func(deviceID string) int {
		return countRowsForTest(t, `SELECT COUNT(*) FROM center_device_config_snapshots WHERE device_id = `, deviceID)
	}
	base := "/devices/" + s.deviceID + "/config-snapshots/"

	store("other-device", 1)
	first := store(s.deviceID, 1000)
	var last string
	for at := int64(1001); at < 1000+maxDeviceConfigSnapshots; at++ {
		last = store(s.deviceID, at)
	}
	if n := count(s.deviceID); n != maxDeviceConfigSnapshots {
		t.Fatalf("snapshots=%d want %d", n, maxDeviceConfigSnapshots)
	}
	last = store(s.deviceID, 2000)
	if n := count(s.deviceID); n != maxDeviceConfigSnapshots {
		t.Fatalf("snapshots after one more=%d want %d", n, maxDeviceConfigSnapshots)
	}
	if rec := s.do(http.MethodGet, "/center-api"+base+first, "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("the oldest snapshot is still there: %d", rec.Code)
	}
	if n := count("other-device"); n != 1 {
		t.Fatalf("snapshots of the other device=%d want 1", n)
	}

	// The device goes back to a configuration that it sent long ago.
	back := store(s.deviceID, 500)
	s.deleteItem(base+back, http.StatusConflict)
	s.deleteItem(base+last, http.StatusOK)
	s.deleteItem(base+last, http.StatusNotFound)

	// A database of an earlier version holds more than the limit.
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		for i := 0; i < 2*maxDeviceConfigSnapshots; i++ {
			if _, err := db.ExecContext(context.Background(), `
INSERT INTO center_device_config_snapshots (device_id, revision, payload_hash, payload_json, size_bytes, created_at_unix, created_at)
VALUES (`+placeholders(driver, 7, 1)+`)`, "other-device", fmt.Sprintf("%064d", i), fmt.Sprintf("%064d", i), "{}", 2, 5000+i, time.Unix(int64(5000+i), 0).UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := PruneDeviceRecords(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The newest ones and the one that is current.
	if n := count("other-device"); n != maxDeviceConfigSnapshots+1 {
		t.Fatalf("snapshots of the other device after the start=%d want %d", n, maxDeviceConfigSnapshots+1)
	}
	if n := count(s.deviceID); n > maxDeviceConfigSnapshots {
		t.Fatalf("snapshots after the start=%d", n)
	}
}

func TestDeleteWAFRuleBundleKeepsTheOneInUse(t *testing.T) {
	s := newOpenAPITestServer(t)
	base := "/devices/" + s.deviceID + "/waf-rules/bundles/"
	old := s.reportBundle([]edgeartifactbundle.RuleFile{{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRequestBodyAccess On\n")}}, 1000)
	assigned := s.reportBundle([]edgeartifactbundle.RuleFile{{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRequestBodyAccess Off\n")}}, 1500)
	current := s.reportBundle([]edgeartifactbundle.RuleFile{{Path: "tukuyomi.conf", Kind: "base", Body: []byte("SecRuleEngine On\n")}}, 2000)
	if _, err := AssignWAFRuleBundleToDevice(context.Background(), WAFRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: assigned, Reason: "test", AssignedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	s.deleteItem(base+current, http.StatusConflict)
	s.deleteItem(base+assigned, http.StatusConflict)
	s.deleteItem(base+old, http.StatusOK)
	s.deleteItem(base+old, http.StatusNotFound)
	s.deleteItem("/devices/other-device/waf-rules/bundles/"+assigned, http.StatusNotFound)
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM center_rule_artifact_files WHERE bundle_revision = `, old); n != 0 {
		t.Fatalf("files of the deleted bundle=%d", n)
	}
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM center_rule_artifact_bundles`); n != 2 {
		t.Fatalf("bundles=%d want 2", n)
	}
}

func TestReportedWAFRuleBundlesAreLimited(t *testing.T) {
	s := newOpenAPITestServer(t)
	report := func(at int64) string {
		return s.reportBundle([]edgeartifactbundle.RuleFile{{Path: "tukuyomi.conf", Kind: "base", Body: fmt.Appendf(nil, "# %d\n", at)}}, at)
	}
	stored := func(revision string) bool {
		return countRowsForTest(t, `SELECT COUNT(*) FROM center_rule_artifact_files WHERE bundle_revision = `, revision) == 1
	}
	assigned := report(1000)
	if _, err := AssignWAFRuleBundleToDevice(context.Background(), WAFRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: assigned, Reason: "test", AssignedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	second := report(1001)
	for at := int64(1002); at < 1001+maxReportedWAFRuleBundles; at++ {
		report(at)
	}
	if !stored(second) {
		t.Fatal("a bundle within the limit was deleted")
	}
	// The device goes back to it and then reports another one.
	if again := report(1001); again != second {
		t.Fatalf("revision=%s want %s", again, second)
	}
	report(2000)
	if !stored(assigned) {
		t.Fatal("the assigned bundle was deleted")
	}
	report(2001)
	if stored(second) {
		t.Fatal("the oldest bundle is still there")
	}
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM center_rule_artifact_bundles`); n != maxReportedWAFRuleBundles+1 {
		t.Fatalf("bundles=%d want %d and the assigned one", n, maxReportedWAFRuleBundles)
	}
	if err := PruneDeviceRecords(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM center_rule_artifact_bundles`); n != maxReportedWAFRuleBundles+1 {
		t.Fatalf("bundles after the start=%d", n)
	}
}

func TestDeleteProxyRuleBundleKeepsTheOneInUse(t *testing.T) {
	s := newOpenAPITestServer(t)
	base := "/devices/" + s.deviceID + "/proxy-rules/bundles/"
	raw, etag, _, err := handler.NormalizeProxyRulesRawStandalone(`{"upstreams":[{"name":"current","url":"http://127.0.0.1:8080"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	builder := edgeconfigsnapshot.New(s.deviceID, s.keyID, "test-build", "go-test")
	builder.AddRawDomain("proxy", etag, []byte(raw))
	snapshot, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreDeviceConfigSnapshot(context.Background(), DeviceConfigSnapshotInsert{
		DeviceID: s.deviceID, Revision: snapshot.Revision, PayloadHash: snapshot.PayloadHash, PayloadJSON: snapshot.PayloadRaw, ReceivedAtUnix: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	build := func(port int) ProxyRuleBundleRecord {
		t.Helper()
		bundle, err := BuildProxyRuleBundleForDevice(context.Background(), ProxyRuleBundleBuild{
			DeviceID: s.deviceID, Raw: fmt.Sprintf(`{"upstreams":[{"name":"next","url":"http://127.0.0.1:%d"}]}`, port),
			SourceConfigRevision: snapshot.Revision, SourceProxyETag: etag, CreatedBy: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return bundle
	}
	unused, used := build(8081), build(8082)
	if _, err := AssignProxyRuleBundleToDevice(context.Background(), ProxyRuleAssignmentUpdate{DeviceID: s.deviceID, BundleRevision: used.BundleRevision, Reason: "test", AssignedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	s.deleteItem(base+used.BundleRevision, http.StatusConflict)
	s.deleteItem(base+unused.BundleRevision, http.StatusOK)
	s.deleteItem(base+unused.BundleRevision, http.StatusNotFound)

	// The device applied it, so the assignment is gone.
	if err := UpsertProxyRuleApplyStatus(context.Background(), ProxyRuleApplyStatusRecord{
		DeviceID: s.deviceID, DesiredBundleRevision: used.BundleRevision, LocalProxyETag: used.PayloadETag,
		ApplyState: "applied", LastAttemptAtUnix: 2000, UpdatedAtUnix: 2000,
	}); err != nil {
		t.Fatal(err)
	}
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM center_device_proxy_rule_assignments`); n != 0 {
		t.Fatalf("assignments after the device applied the rules=%d", n)
	}
	s.deleteItem(base+used.BundleRevision, http.StatusConflict)
}

func TestDeletePackageAndRuntimeArtifactRemovesTheFile(t *testing.T) {
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	deviceID := "tky-app-deploy-delete"
	insertRemoteSSHApprovedDeviceForTest(t, deviceID)
	roots := []AppDeployRootRecord{{
		RootID: "document_root", RuntimeField: "document_root", SourcePath: "data/runtime-sites/app-1/public",
		PackagePrefix: "public", TargetSubpath: "public", RuntimeSubpath: "public", Required: true,
	}}
	if err := UpsertAppDeployCandidates(ctx, deviceID, []AppDeployCandidateRecord{{AppID: "app-1", RuntimeFamily: "php-fpm", RuntimeID: "php85", Roots: roots}}, 1000); err != nil {
		t.Fatal(err)
	}
	store := func(text string) AppDeployPackageRecord {
		t.Helper()
		pkg, _, err := StoreAppDeployPackage(ctx, AppDeployPackageImport{
			DeviceID: deviceID, AppID: "app-1", RuntimeFamily: "php-fpm", RuntimeID: "php85", Roots: roots, SourceType: AppDeploySourceUpload,
			Archive: testAppDeployZip(t, map[string]string{"public/index.php": text}), UploadedBy: "operator", UploadedAtUnix: 1001, UpsertProfile: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}
	unused, requested := store("one"), store("two")
	if _, err := CreateAppDeployRequest(ctx, AppDeployRequestUpdate{
		DeviceID: deviceID, AppID: "app-1", Operation: AppDeployOperationDeploy, PackageRevision: requested.PackageRevision,
		RuntimeFamily: "php-fpm", RuntimeID: "php85", Roots: roots, RestartBehavior: "restart-runtime", ScriptTimeoutSec: 60,
		Reason: "test", RequestedBy: "test", RequestedAtUnix: 1002,
	}); err != nil {
		t.Fatal(err)
	}
	fileOf := func(kind, revision, ext string) string {
		t.Helper()
		path, err := centerPayloadFilePath(kind, revision, ext)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}
	if err := DeleteAppDeployPackage(ctx, deviceID, requested.PackageRevision); err != ErrStoredItemInUse {
		t.Fatalf("delete the requested package: %v", err)
	}
	if err := DeleteAppDeployPackage(ctx, "another-device", unused.PackageRevision); err != ErrStoredItemNotFound {
		t.Fatalf("delete the package of another device: %v", err)
	}
	if !exists(fileOf(centerPayloadAppDeploy, unused.PackageRevision, centerPayloadAppDeployExt)) || !exists(fileOf(centerPayloadAppDeploy, requested.PackageRevision, centerPayloadAppDeployExt)) {
		t.Fatal("a refused delete removed a file")
	}
	if err := DeleteAppDeployPackage(ctx, deviceID, unused.PackageRevision); err != nil {
		t.Fatal(err)
	}
	if exists(fileOf(centerPayloadAppDeploy, unused.PackageRevision, centerPayloadAppDeployExt)) {
		t.Fatal("the file of the deleted package is still there")
	}
	if err := UpsertAppDeployApplyStatuses(ctx, deviceID, []AppDeployApplyStatusRecord{{
		AppID: "app-1", DesiredPackageRevision: requested.PackageRevision, LocalPackageRevision: requested.PackageRevision, LocalPackageHash: requested.PackageHash, ApplyState: "applied",
	}}, 1003); err != nil {
		t.Fatal(err)
	}
	if err := DeleteAppDeployPackage(ctx, deviceID, requested.PackageRevision); err != ErrStoredItemInUse {
		t.Fatalf("delete the running package: %v", err)
	}

	build, err := runtimeArtifactBundleForStoreTest(time.Unix(1000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := StoreRuntimeArtifactBundle(ctx, build.Compressed, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := fileOf(centerPayloadRuntimeArtifacts, artifact.ArtifactRevision, centerPayloadRuntimeArtifactExt)
	if !exists(path) {
		t.Fatal("the artifact has no file")
	}
	if err := DeleteRuntimeArtifact(ctx, artifact.ArtifactRevision); err != nil {
		t.Fatal(err)
	}
	if exists(path) {
		t.Fatal("the file of the deleted artifact is still there")
	}
	if err := DeleteRuntimeArtifact(ctx, artifact.ArtifactRevision); err != ErrStoredItemNotFound {
		t.Fatalf("delete it again: %v", err)
	}
}
