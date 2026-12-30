package handler

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestResolvePHPRuntimeIdentityUsesConfiguredCurrentUserAndGroup(t *testing.T) {
	mat := PHPRuntimeMaterializedStatus{
		RuntimeID: "php82",
		RunUser:   strconv.Itoa(os.Geteuid()),
		RunGroup:  strconv.Itoa(os.Getegid()),
	}
	identity, err := resolvePHPRuntimeIdentity(mat)
	if err != nil {
		t.Fatalf("resolvePHPRuntimeIdentity: %v", err)
	}
	if identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid()) {
		t.Fatalf("identity mismatch: %+v current uid=%d gid=%d", identity, os.Geteuid(), os.Getegid())
	}
	if identity.EffectiveUser == "" || identity.EffectiveGroup == "" {
		t.Fatalf("effective labels should not be empty: %+v", identity)
	}
}

func TestValidatePHPRuntimeLaunchRejectsPrivilegeTransitionWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root current user")
	}
	mat := PHPRuntimeMaterializedStatus{
		RuntimeID: "php82",
		RunUser:   strconv.Itoa(os.Geteuid() + 1),
		RunGroup:  strconv.Itoa(os.Getegid() + 1),
	}
	identity, err := resolvePHPRuntimeIdentity(mat)
	if err != nil {
		t.Fatalf("resolvePHPRuntimeIdentity: %v", err)
	}
	if err := validatePHPRuntimePrivilegeTransition(identity); err == nil {
		t.Fatal("expected privilege transition error")
	} else if !strings.Contains(err.Error(), "cannot switch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRuntimeDirectoryAccessRequiresDirectChild(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()
	dir := t.TempDir()
	file := filepath.Join(dir, "config")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity := phpRuntimeResolvedIdentity{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	php := PHPRuntimeMaterializedStatus{RuntimeID: filepath.Base(dir), RuntimeDir: dir, ConfigFile: file}
	if err := ensurePHPRuntimeRuntimeDirAccess(php, identity); err == nil {
		t.Error("expected PHP-FPM runtime directory error")
	}
	psgi := PSGIRuntimeMaterializedStatus{ProcessID: filepath.Base(dir), RuntimeDir: dir, ManifestFile: file}
	if err := ensurePSGIRuntimeDirAccess(psgi, identity); err == nil {
		t.Error("expected PSGI runtime directory error")
	}
}

func TestRuntimeDirectoryAccessHandsOnlyTheRuntimeDirectoryToTheRuntimeUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("handing files to another user needs root")
	}
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	const runtimeUID, runtimeGID = 65534, 65534
	identity := phpRuntimeResolvedIdentity{UID: runtimeUID, GID: runtimeGID}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ownerOf := func(path string) (int, int) {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		return int(stat.Uid), int(stat.Gid)
	}

	phpDir := filepath.Join("data", "php-fpm", "runtime", "php82")
	psgiDir := filepath.Join("data", "psgi", "runtime", "app")
	for _, dir := range []string{filepath.Join(phpDir, "pools"), psgiDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	phpConfig, psgiManifest := filepath.Join(phpDir, "php-fpm.conf"), filepath.Join(psgiDir, "process.json")
	for _, path := range []string{phpConfig, psgiManifest, filepath.Join(phpDir, "pools", "app.conf")} {
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{phpDir, psgiDir} {
		if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
	}
	php := PHPRuntimeMaterializedStatus{RuntimeID: "php82", RuntimeDir: phpDir, ConfigFile: phpConfig}
	if err := ensurePHPRuntimeRuntimeDirAccess(php, identity); err != nil {
		t.Fatalf("ensurePHPRuntimeRuntimeDirAccess: %v", err)
	}
	psgi := PSGIRuntimeMaterializedStatus{ProcessID: "app", RuntimeDir: psgiDir, ManifestFile: psgiManifest}
	if err := ensurePSGIRuntimeDirAccess(psgi, identity); err != nil {
		t.Fatalf("ensurePSGIRuntimeDirAccess: %v", err)
	}
	for _, path := range []string{phpDir, filepath.Join(phpDir, "pools", "app.conf"), filepath.Join(phpDir, "link"), psgiDir, psgiManifest, filepath.Join(psgiDir, "link")} {
		if uid, gid := ownerOf(path); uid != runtimeUID || gid != runtimeGID {
			t.Errorf("%s owner=%d:%d want %d:%d", path, uid, gid, runtimeUID, runtimeGID)
		}
	}
	if uid, gid := ownerOf(outside); uid == runtimeUID || gid == runtimeGID {
		t.Errorf("file outside the runtime directories was handed over: %d:%d", uid, gid)
	}
}

func TestValidatePHPRuntimeLaunchRejectsUnreadableDocumentRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root current user")
	}
	tmp := t.TempDir()
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()
	t.Chdir(tmp)
	runtimeDir := filepath.Join("data", "php-fpm", "runtime", "php82")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "pools"), 0o755); err != nil {
		t.Fatalf("MkdirAll(runtime): %v", err)
	}
	configFile := filepath.Join(runtimeDir, "php-fpm.conf")
	poolFile := filepath.Join(runtimeDir, "pools", "app.conf")
	if err := os.WriteFile(configFile, []byte("[global]\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(config): %v", err)
	}
	if err := os.WriteFile(poolFile, []byte("[app]\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(pool): %v", err)
	}
	docroot := filepath.Join(tmp, "docroot")
	if err := os.MkdirAll(docroot, 0o700); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.Chmod(docroot, 0o600); err != nil {
		t.Fatalf("Chmod(docroot): %v", err)
	}

	mat := PHPRuntimeMaterializedStatus{
		RuntimeID:     "php82",
		RunUser:       strconv.Itoa(os.Geteuid()),
		RunGroup:      strconv.Itoa(os.Getegid()),
		RuntimeDir:    runtimeDir,
		ConfigFile:    configFile,
		PoolFiles:     []string{poolFile},
		DocumentRoots: []string{docroot},
	}
	identity, err := resolvePHPRuntimeIdentity(mat)
	if err != nil {
		t.Fatalf("resolvePHPRuntimeIdentity: %v", err)
	}
	if err := validatePHPRuntimeLaunch(mat, identity); err == nil {
		t.Fatal("expected document_root access error")
	} else if !strings.Contains(err.Error(), "document_root") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRuntimeConfigFilePermissions(t *testing.T) {
	dir := t.TempDir()
	phpDir, psgiDir := filepath.Join(dir, "php"), filepath.Join(dir, "psgi")
	pool := filepath.Join(phpDir, "pools", "app.conf")
	php := phpRuntimeMaterialization{RuntimeID: "php", RuntimeDir: phpDir, ConfigFile: filepath.Join(phpDir, "php-fpm.conf"),
		ConfigBody: "[global]\n", Pools: map[string]string{pool: "[app]\n"}}
	psgi := PSGIRuntimeMaterializedStatus{ProcessID: "app", RuntimeDir: psgiDir, ManifestFile: filepath.Join(psgiDir, "process.json"),
		Env: map[string]string{"APP_MODE": "production"}}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65534, 65534
		php.RunUser, php.RunGroup = strconv.Itoa(uid), strconv.Itoa(gid)
		psgi.RunUser, psgi.RunGroup = php.RunUser, php.RunGroup
	}
	for i := range 2 {
		if err := writePHPRuntimeMaterialization(php); err != nil {
			t.Fatal(err)
		}
		if err := writePSGIRuntimeMaterialization(psgi); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{php.ConfigFile, pool, psgi.ManifestFile} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			stat := info.Sys().(*syscall.Stat_t)
			if info.Mode().Perm() != 0o600 || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) {
				t.Errorf("%s mode=%o owner=%d:%d, want 0600 %d:%d", path, info.Mode().Perm(), stat.Uid, stat.Gid, uid, gid)
			}
			if i == 0 {
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
