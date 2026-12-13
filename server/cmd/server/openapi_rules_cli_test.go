package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOpenAPIRulesCommandConfig(t *testing.T) {
	cfg, err := parseOpenAPIRulesCommandConfig([]string{"--name", "device-api", "--out", "out", "--lock", "old.lock.yaml", "api/openapi.yaml", "api/common.yaml"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Name != "device-api" || cfg.Out != "out" || cfg.Lock != "old.lock.yaml" || cfg.CRSRulesDir != "rules/crs/rules" || len(cfg.Files) != 2 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	for _, args := range [][]string{
		{"-out", "out", "openapi.yaml"},
		{"-name", "device-api", "openapi.yaml"},
		{"-name", "device-api", "-out", "out"},
		{"-name", "Device API", "-out", "out", "openapi.yaml"},
		{"-name", "device-api", "-out", "out", "-crs-rules-dir", "../rules", "openapi.yaml"},
		{"-name", "device-api", "-out", "out", "-crs-rules-dir", "rules", "openapi.yaml"},
	} {
		if _, err := parseOpenAPIRulesCommandConfig(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestRunOpenAPIRulesWritesTheAssetTree(t *testing.T) {
	spec, err := os.ReadFile("../../internal/openapirules/testdata/device-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	specPath := filepath.Join(dir, "api", "device-api.yaml")
	if err := os.MkdirAll(filepath.Dir(specPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(specPath, spec, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	cfg, err := parseOpenAPIRulesCommandConfig([]string{"-name", "device-api", "-out", out, specPath})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := runOpenAPIRules(cfg, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	conf := filepath.Join(out, "rules", "crs", "rules", "REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf")
	schema := filepath.Join(out, "rules", "crs", "tukuyomi-openapi", "device-api", "schemas", "createUser.json")
	lock := filepath.Join(out, "device-api.lock.yaml")
	for _, p := range []string{conf, schema, lock, filepath.Join(out, "device-api.ir.yaml")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
	}
	rules, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rules), "@validateSchema rules/crs/tukuyomi-openapi/device-api/schemas/createUser.json") {
		t.Fatal("the rules do not point at the schema's asset path")
	}
	if !strings.Contains(stderr.String(), "warning: NO_MAX_BODY_BYTES") {
		t.Fatalf("warnings not printed:\n%s", stderr.String())
	}

	// A second run without -lock must not overwrite the earlier rule IDs.
	if err := runOpenAPIRules(cfg, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "-lock") {
		t.Fatalf("second run without -lock: %v", err)
	}
	// With the lock the output is the same, byte for byte.
	cfg.Lock = lock
	if err := runOpenAPIRules(cfg, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rules, again) {
		t.Fatal("output changed between runs with the same lock")
	}
}

func TestReadOpenAPIRuleSourcesKeepsRelativeReferences(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"api/main.yaml": "a", "common/s.yaml": "b"} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files, mainPath, err := readOpenAPIRuleSources([]string{filepath.Join(dir, "api", "main.yaml"), filepath.Join(dir, "common", "s.yaml")}, "")
	if err != nil {
		t.Fatal(err)
	}
	if files[0].Path != "api/main.yaml" || files[1].Path != "common/s.yaml" || mainPath != "api/main.yaml" {
		t.Fatalf("paths %q %q main %q", files[0].Path, files[1].Path, mainPath)
	}
}
