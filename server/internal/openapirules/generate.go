package openapirules

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3"
	"go.yaml.in/yaml/v4"
)

// Options are the settings that come from where the output is deployed
// rather than from the description.
type Options struct {
	// AssetDir is the directory that holds the body schemas in the WAF rule
	// asset tree. @validateSchema reads AssetDir + "/" + Body.SchemaFile
	// from Coraza's root file system, so it must be relative.
	AssetDir string
}

// Input is everything one generation reads.
type Input struct {
	Files     []File
	Main      string
	Overrides []byte
	Lock      []byte
	Options   Options
}

// OutputFile is one generated file. Path is its place in the WAF rule asset
// tree for schemas, and its bare name for the other outputs.
type OutputFile struct {
	Path string
	Data []byte
}

// Output is the result of one generation.
type Output struct {
	// Main is the file read as the description.
	Main      string
	IR        *IR
	IRYAML    []byte
	Conf      []byte
	Schemas   []OutputFile
	Lock      []byte
	Warnings  []Warning
	RuleCount int
}

var assetDirPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`)

// Generate runs the four stages.
func Generate(in Input) (*Output, error) {
	assetDir := strings.Trim(in.Options.AssetDir, "/")
	if !assetDirPattern.MatchString(assetDir) || path.Clean(assetDir) != assetDir || strings.HasPrefix(assetDir, "..") {
		return nil, fmt.Errorf("asset directory %q must be a relative path of letters, digits, '.', '_', '-' and '/'", in.Options.AssetDir)
	}
	overrides, err := ParseOverrides(in.Overrides)
	if err != nil {
		return nil, err
	}
	policy, err := overrides.ApplyPolicy(DefaultPolicy())
	if err != nil {
		return nil, fmt.Errorf("overrides: %w", err)
	}
	loaded, err := Load(in.Files, in.Main)
	if err != nil {
		return nil, err
	}
	norm, err := Normalize(loaded, policy)
	if err != nil {
		return nil, err
	}
	ir := norm.IR
	if err := overrides.ApplyOperations(ir); err != nil {
		return nil, err
	}

	lock, err := ParseLock(in.Lock)
	if err != nil {
		return nil, err
	}
	if len(lock.Rules) > 0 && lock.RuleIDBase != policy.RuleIDBase {
		ir.Warnings = append(ir.Warnings, Warning{At: "lock", Code: WarnLockReset, Message: fmt.Sprintf("rule_id_base changed from %d to %d; every rule gets a new ID", lock.RuleIDBase, policy.RuleIDBase)})
		lock = &Lock{LockVersion: LockVersion, Rules: map[string]int{}}
	}
	lock.RuleIDBase = policy.RuleIDBase

	e := &emitter{ir: ir, assetDir: assetDir, alloc: newAllocator(lock, policy.RuleIDBase)}
	if err := e.emit(); err != nil {
		return nil, err
	}
	ir.Warnings = append(ir.Warnings, e.warnings...)
	sortWarnings(ir.Warnings)

	out := &Output{Main: loaded.Main, IR: ir, Conf: []byte(e.b.String()), RuleCount: e.ruleCount, Warnings: ir.Warnings}

	stamp := headerStamp(ir)
	schemaFiles := referencedSchemas(ir)
	for _, name := range schemaFiles {
		doc := norm.Schemas[name]
		if doc == nil {
			continue
		}
		withComment := make(map[string]any, len(doc)+1)
		for k, v := range doc {
			withComment[k] = v
		}
		withComment["$comment"] = stamp
		data, err := marshalJSON(withComment)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out.Schemas = append(out.Schemas, OutputFile{Path: assetDir + "/" + name, Data: data})
	}

	out.Lock, err = lock.Marshal(yamlHeader(ir, "Rule ID lock. Keep it with the overrides; it keeps rule IDs stable when the rules are generated again."))
	if err != nil {
		return nil, err
	}
	irYAML, err := marshalYAML(ir)
	if err != nil {
		return nil, err
	}
	out.IRYAML = append([]byte(yamlHeader(ir, "Intermediate representation. Change it through the overrides.")), irYAML...)

	if err := Check(out.Conf, out.Schemas); err != nil {
		return nil, fmt.Errorf("generated rules do not load: %w", err)
	}
	return out, nil
}

func headerStamp(ir *IR) string {
	return fmt.Sprintf("tukuyomi OpenAPI allow rules; source sha256:%s; generator:%s; mode:%s", ir.Source.SHA256, GeneratorVersion, ir.Policy.Mode)
}

func yamlHeader(ir *IR, purpose string) string {
	return fmt.Sprintf("# %s\n# source sha256: %s\n# generator: %s\n# mode: %s\n",
		oneLine(purpose), ir.Source.SHA256, GeneratorVersion, ir.Policy.Mode)
}

func referencedSchemas(ir *IR) []string {
	seen := map[string]bool{}
	var out []string
	for _, op := range ir.Operations {
		if op.Body != nil && op.Body.SchemaFile != "" && !seen[op.Body.SchemaFile] {
			seen[op.Body.SchemaFile] = true
			out = append(out, op.Body.SchemaFile)
		}
	}
	sort.Strings(out)
	return out
}

func marshalYAML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortWarnings(ws []Warning) {
	sort.SliceStable(ws, func(i, j int) bool {
		if ws[i].At != ws[j].At {
			return ws[i].At < ws[j].At
		}
		return ws[i].Code < ws[j].Code
	})
}

// Check loads the rules into Coraza, with the schemas in its root file
// system, the way a gateway loads them. It catches output that the gateway
// would refuse.
func Check(conf []byte, schemas []OutputFile) error {
	if err := checkLineLengths(string(conf)); err != nil {
		return err
	}
	root := fstest.MapFS{}
	for _, s := range schemas {
		root[s.Path] = &fstest.MapFile{Data: s.Data}
	}
	cfg := coraza.NewWAFConfig().WithRootFS(fs.FS(root)).WithDirectives(string(conf))
	_, err := coraza.NewWAF(cfg)
	return err
}

// checkLineLengths refuses a rule that Coraza cannot read. Coraza reads rule
// files with a bufio.Scanner and ignores its error, so at a longer line it
// would silently stop: the rules after it would be missing, and a skipAfter
// to a missing marker would also skip the CRS.
func checkLineLengths(conf string) error {
	at := "rules"
	for line := range strings.Lines(conf) {
		if strings.HasPrefix(line, "#") {
			at = strings.Trim(line, "#-= \n")
			continue
		}
		if len(line) > bufio.MaxScanTokenSize {
			return fmt.Errorf("%s: a rule of %d bytes is longer than the %d bytes that a gateway can read; shorten the enum or the pattern", at, len(line), bufio.MaxScanTokenSize)
		}
	}
	return nil
}

// CRSRuleFilePrefix starts the file name of a rule set's rules in the CRS
// rules directory. The CRS loads its files in name order and reserves the 900
// position for exclusions that run before it, so the rules sort after
// REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf and before
// REQUEST-901-INITIALIZATION.conf.
const CRSRuleFilePrefix = "REQUEST-900-TUKUYOMI-OPENAPI-"

// CRSRuleFileName is the file name of a rule set's rules in the CRS rules
// directory.
func CRSRuleFileName(name string) string {
	return CRSRuleFilePrefix + name + ".conf"
}

var ruleSetNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidateRuleSetName checks a rule set name, which becomes part of file
// names and paths.
func ValidateRuleSetName(name string) error {
	if !ruleSetNamePattern.MatchString(name) {
		return fmt.Errorf("the name %q must be 1 to 63 lowercase letters, digits or '-' and start with a letter or digit", name)
	}
	return nil
}
