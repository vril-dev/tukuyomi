package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"tukuyomi/internal/openapirules"
)

// openapi-rules generates allow rules from an OpenAPI description without
// Center. It writes the files at their place in the WAF rule asset tree, so
// the output's rules/ directory can be copied into the directory that
// db-import-waf-rule-assets imports.

const defaultOpenAPICRSRulesDir = "rules/crs/rules"

type openAPIRulesOutputFile struct {
	path string
	data []byte
}

type openAPIRulesCommandConfig struct {
	Name        string
	Out         string
	Overrides   string
	Lock        string
	Main        string
	CRSRulesDir string
	Files       []string
}

func runOpenAPIRulesCommand(args []string) {
	cfg, err := parseOpenAPIRulesCommandConfig(args)
	if err != nil {
		logFatalOpenAPIRules(err)
	}
	if err := runOpenAPIRules(cfg, os.Stdout, os.Stderr); err != nil {
		logFatalOpenAPIRules(err)
	}
}

func logFatalOpenAPIRules(err error) {
	fmt.Fprintf(os.Stderr, "openapi-rules: %v\n", err)
	os.Exit(2)
}

func parseOpenAPIRulesCommandConfig(args []string) (openAPIRulesCommandConfig, error) {
	fs := flag.NewFlagSet("openapi-rules", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := openAPIRulesCommandConfig{}
	fs.StringVar(&cfg.Name, "name", "", "rule set name")
	fs.StringVar(&cfg.Out, "out", "", "output directory")
	fs.StringVar(&cfg.Overrides, "overrides", "", "overrides file")
	fs.StringVar(&cfg.Lock, "lock", "", "lock file from the previous run")
	fs.StringVar(&cfg.Main, "main", "", "main description file when several are given")
	fs.StringVar(&cfg.CRSRulesDir, "crs-rules-dir", defaultOpenAPICRSRulesDir, "paths.crs_rules_dir of the Gateway")
	if err := fs.Parse(args); err != nil {
		return openAPIRulesCommandConfig{}, err
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.Out = strings.TrimSpace(cfg.Out)
	cfg.Overrides = strings.TrimSpace(cfg.Overrides)
	cfg.Lock = strings.TrimSpace(cfg.Lock)
	cfg.Main = strings.TrimSpace(cfg.Main)
	cfg.CRSRulesDir = strings.Trim(strings.TrimSpace(filepath.ToSlash(cfg.CRSRulesDir)), "/")
	cfg.Files = fs.Args()
	if cfg.Name == "" || cfg.Out == "" || len(cfg.Files) == 0 {
		return openAPIRulesCommandConfig{}, errors.New("usage: tukuyomi openapi-rules -name <name> -out <dir> [-overrides <file>] [-lock <file>] [-main <file>] [-crs-rules-dir <dir>] <description> [referenced files...]")
	}
	if err := openapirules.ValidateRuleSetName(cfg.Name); err != nil {
		return openAPIRulesCommandConfig{}, err
	}
	if cfg.CRSRulesDir == "" || path.Clean(cfg.CRSRulesDir) != cfg.CRSRulesDir || strings.HasPrefix(cfg.CRSRulesDir, "..") || path.Dir(cfg.CRSRulesDir) == "." {
		return openAPIRulesCommandConfig{}, fmt.Errorf("-crs-rules-dir %q must be a relative path with a parent directory, like %s", cfg.CRSRulesDir, defaultOpenAPICRSRulesDir)
	}
	return cfg, nil
}

// openAPIRulesAssetDir is where the body schemas go. The import reads the
// whole CRS directory, the parent of the CRS rules directory, so the schemas
// sit under it.
func openAPIRulesAssetDir(cfg openAPIRulesCommandConfig) string {
	return path.Dir(cfg.CRSRulesDir) + "/tukuyomi-openapi/" + cfg.Name
}

func runOpenAPIRules(cfg openAPIRulesCommandConfig, stdout, stderr io.Writer) error {
	files, mainPath, err := readOpenAPIRuleSources(cfg.Files, cfg.Main)
	if err != nil {
		return err
	}
	in := openapirules.Input{
		Files:   files,
		Main:    mainPath,
		Options: openapirules.Options{AssetDir: openAPIRulesAssetDir(cfg)},
	}
	if cfg.Overrides != "" {
		if in.Overrides, err = os.ReadFile(cfg.Overrides); err != nil {
			return err
		}
	}
	lockOut := filepath.Join(cfg.Out, cfg.Name+".lock.yaml")
	if cfg.Lock != "" {
		if in.Lock, err = os.ReadFile(cfg.Lock); err != nil {
			return err
		}
	} else if _, err := os.Stat(lockOut); err == nil {
		// Writing over it would drop the rule IDs of the earlier run.
		return fmt.Errorf("%s exists; pass it with -lock to keep the rule IDs, or remove it to start over", lockOut)
	}

	out, err := openapirules.Generate(in)
	if err != nil {
		return err
	}
	for _, w := range out.Warnings {
		applied := ""
		if w.Applied != nil {
			applied = fmt.Sprintf(" (applied %d)", *w.Applied)
		}
		fmt.Fprintf(stderr, "warning: %s %s: %s%s\n", w.Code, w.At, w.Message, applied)
	}

	schemaDir := filepath.Join(cfg.Out, filepath.FromSlash(openAPIRulesAssetDir(cfg)), "schemas")
	if err := removeOldOpenAPISchemas(schemaDir); err != nil {
		return err
	}
	written := []openAPIRulesOutputFile{
		{filepath.Join(cfg.Out, filepath.FromSlash(cfg.CRSRulesDir), openapirules.CRSRuleFileName(cfg.Name)), out.Conf},
	}
	for _, s := range out.Schemas {
		written = append(written, openAPIRulesOutputFile{filepath.Join(cfg.Out, filepath.FromSlash(s.Path)), s.Data})
	}
	written = append(written,
		openAPIRulesOutputFile{lockOut, out.Lock},
		openAPIRulesOutputFile{filepath.Join(cfg.Out, cfg.Name+".ir.yaml"), out.IRYAML},
	)
	for _, f := range written {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f.path, f.data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "wrote %s\n", f.path)
	}
	fmt.Fprintf(stdout, "%d rules, %d warnings, mode %s, source sha256 %s\n", out.RuleCount, len(out.Warnings), out.IR.Policy.Mode, out.IR.Source.SHA256)
	return nil
}

// removeOldOpenAPISchemas removes the schemas of an earlier run, so a body
// that left the description does not leave its schema behind.
func removeOldOpenAPISchemas(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// readOpenAPIRuleSources reads the description files. Their names become
// relative to the deepest directory that holds all of them, which keeps
// references such as ../common/schemas.yaml resolvable.
func readOpenAPIRuleSources(paths []string, mainFile string) ([]openapirules.File, string, error) {
	abs := make([]string, 0, len(paths))
	for _, p := range paths {
		a, err := filepath.Abs(p)
		if err != nil {
			return nil, "", err
		}
		abs = append(abs, a)
	}
	base := filepath.Dir(abs[0])
	for _, a := range abs[1:] {
		for !strings.HasPrefix(a, base+string(filepath.Separator)) && base != filepath.Dir(base) {
			base = filepath.Dir(base)
		}
	}
	relative := func(a string) (string, error) {
		rel, err := filepath.Rel(base, a)
		if err != nil {
			return "", err
		}
		return filepath.ToSlash(rel), nil
	}
	files := make([]openapirules.File, 0, len(abs))
	for _, a := range abs {
		data, err := os.ReadFile(a)
		if err != nil {
			return nil, "", err
		}
		rel, err := relative(a)
		if err != nil {
			return nil, "", err
		}
		files = append(files, openapirules.File{Path: rel, Data: data})
	}
	mainPath := ""
	switch {
	case mainFile != "":
		a, err := filepath.Abs(mainFile)
		if err != nil {
			return nil, "", err
		}
		if mainPath, err = relative(a); err != nil {
			return nil, "", err
		}
	case len(files) > 1:
		// The first file named on the command line is the description.
		mainPath = files[0].Path
	}
	return files, mainPath, nil
}
