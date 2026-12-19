package openapirules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"

	"go.yaml.in/yaml/v4"
)

// Overrides are the operator's changes to the IR. They live in their own
// file, so a new version of the description does not erase them.
type Overrides struct {
	Policy      *PolicyOverride              `yaml:"policy,omitempty"`
	ScopePrefix *string                      `yaml:"scope_prefix,omitempty"`
	Operations  map[string]OperationOverride `yaml:"operations,omitempty"`
}

// PolicyOverride changes the settings of the whole rule set. Fields left out
// keep their default.
type PolicyOverride struct {
	Mode                *string   `yaml:"mode,omitempty"`
	UnknownEndpoint     *string   `yaml:"unknown_endpoint,omitempty"`
	UnknownMethod       *string   `yaml:"unknown_method,omitempty"`
	UnknownQueryParam   *string   `yaml:"unknown_query_param,omitempty"`
	UndeclaredBody      *string   `yaml:"undeclared_body,omitempty"`
	DefaultMaxLength    *int      `yaml:"default_max_length,omitempty"`
	DefaultMaxBodyBytes *int      `yaml:"default_max_body_bytes,omitempty"`
	TrailingSlash       *string   `yaml:"trailing_slash,omitempty"`
	AllowHeadForGet     *bool     `yaml:"allow_head_for_get,omitempty"`
	RuleIDBase          *int      `yaml:"rule_id_base,omitempty"`
	CRSExclusionTags    *[]string `yaml:"crs_exclusion_tags,omitempty"`
}

// OperationOverride changes one operation, named by its key, for example
// "GET /users/{id}".
type OperationOverride struct {
	Enforce *string         `yaml:"enforce,omitempty"`
	Params  []ParamOverride `yaml:"params,omitempty"`
	Body    *BodyOverride   `yaml:"body,omitempty"`
}

// ParamOverride changes one parameter, named by In and Name. For form fields
// In is "form".
type ParamOverride struct {
	In        string    `yaml:"in"`
	Name      string    `yaml:"name"`
	Required  *bool     `yaml:"required,omitempty"`
	Format    *string   `yaml:"format,omitempty"`
	Pattern   *string   `yaml:"pattern,omitempty"`
	Enum      *[]string `yaml:"enum,omitempty"`
	MinLength *int      `yaml:"min_length,omitempty"`
	MaxLength *int      `yaml:"max_length,omitempty"`
	Min       *int64    `yaml:"min,omitempty"`
	Max       *int64    `yaml:"max,omitempty"`
	Skip      *bool     `yaml:"skip,omitempty"`
}

// BodyOverride changes the request body checks of one operation.
type BodyOverride struct {
	Required             *bool `yaml:"required,omitempty"`
	MaxBytes             *int  `yaml:"max_bytes,omitempty"`
	RequireContentLength *bool `yaml:"require_content_length,omitempty"`
	ValidateSchema       *bool `yaml:"validate_schema,omitempty"`
}

// Policy limits.
const (
	maxDefaultLength = 1 << 20
	maxBodyBytes     = 32 << 20
	ruleIDSpan       = 10000
)

var crsTagPattern = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,64}$`)

// ParseOverrides reads an overrides file. Unknown fields are errors, so a
// misspelt setting is not silently ignored.
func ParseOverrides(data []byte) (*Overrides, error) {
	out := &Overrides{}
	if len(bytes.TrimSpace(data)) == 0 {
		return out, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("overrides: %w", err)
	}
	return out, nil
}

// ApplyPolicy returns the default policy with the overrides applied.
func (o *Overrides) ApplyPolicy(p Policy) (Policy, error) {
	if o == nil || o.Policy == nil {
		return p, ValidatePolicy(p)
	}
	po := o.Policy
	setString := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	setString(&p.Mode, po.Mode)
	setString(&p.UnknownEndpoint, po.UnknownEndpoint)
	setString(&p.UnknownMethod, po.UnknownMethod)
	setString(&p.UnknownQueryParam, po.UnknownQueryParam)
	setString(&p.UndeclaredBody, po.UndeclaredBody)
	setString(&p.TrailingSlash, po.TrailingSlash)
	if po.DefaultMaxLength != nil {
		p.DefaultMaxLength = *po.DefaultMaxLength
	}
	if po.DefaultMaxBodyBytes != nil {
		p.DefaultMaxBodyBytes = *po.DefaultMaxBodyBytes
	}
	if po.AllowHeadForGet != nil {
		p.AllowHeadForGet = *po.AllowHeadForGet
	}
	if po.RuleIDBase != nil {
		p.RuleIDBase = *po.RuleIDBase
	}
	if po.CRSExclusionTags != nil {
		p.CRSExclusionTags = append([]string(nil), (*po.CRSExclusionTags)...)
	}
	return p, ValidatePolicy(p)
}

// ValidatePolicy checks that every setting has a supported value.
func ValidatePolicy(p Policy) error {
	if p.Mode != ModeDetect && p.Mode != ModeEnforce {
		return fmt.Errorf("policy.mode must be detect or enforce, not %q", p.Mode)
	}
	for name, v := range map[string]string{
		"unknown_endpoint":    p.UnknownEndpoint,
		"unknown_method":      p.UnknownMethod,
		"unknown_query_param": p.UnknownQueryParam,
		"undeclared_body":     p.UndeclaredBody,
	} {
		if v != ActionDeny && v != ActionLog && v != ActionPass {
			return fmt.Errorf("policy.%s must be deny, log or pass, not %q", name, v)
		}
	}
	if p.TrailingSlash != TrailingSlashStrict && p.TrailingSlash != TrailingSlashIgnore {
		return fmt.Errorf("policy.trailing_slash must be strict or ignore, not %q", p.TrailingSlash)
	}
	if p.DefaultMaxLength < 1 || p.DefaultMaxLength > maxDefaultLength {
		return fmt.Errorf("policy.default_max_length must be between 1 and %d", maxDefaultLength)
	}
	if p.DefaultMaxBodyBytes < 1 || p.DefaultMaxBodyBytes > maxBodyBytes {
		return fmt.Errorf("policy.default_max_body_bytes must be between 1 and %d", maxBodyBytes)
	}
	if err := validateRuleIDBase(p.RuleIDBase); err != nil {
		return err
	}
	for _, tag := range p.CRSExclusionTags {
		if !crsTagPattern.MatchString(tag) {
			return fmt.Errorf("policy.crs_exclusion_tags: %q is not a valid tag", tag)
		}
	}
	return nil
}

// validateRuleIDBase keeps the rule set out of the ranges that tukuyomi and
// the OWASP CRS use: 100000-199999 for the base rules and the false-positive
// tuner, and 900000 and above for the CRS and tukuyomi's built-in rules.
func validateRuleIDBase(base int) error {
	if base < 1 || base%100 != 0 {
		return fmt.Errorf("policy.rule_id_base must be a positive multiple of 100, not %d", base)
	}
	last := base + ruleIDSpan - 1
	if last >= 900000 {
		return fmt.Errorf("policy.rule_id_base: rule IDs %d-%d reach the CRS range (900000 and above)", base, last)
	}
	if base <= 199999 && last >= 100000 {
		return fmt.Errorf("policy.rule_id_base: rule IDs %d-%d overlap the tukuyomi rules (100000-199999)", base, last)
	}
	return nil
}

// ApplyOperations layers the operation overrides onto the IR. Overrides that
// name an operation or a parameter the IR does not have are reported as
// warnings, so an operator notices when the description changed under them.
func (o *Overrides) ApplyOperations(ir *IR) error {
	if o == nil {
		return nil
	}
	if o.ScopePrefix != nil {
		ir.ScopePrefix = cleanPrefix(*o.ScopePrefix)
	}
	if len(o.Operations) == 0 {
		return nil
	}
	index := map[string]int{}
	for i := range ir.Operations {
		index[ir.Operations[i].Key] = i
	}
	keys := make([]string, 0, len(o.Operations))
	for k := range o.Operations {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		ov := o.Operations[key]
		i, ok := index[key]
		if !ok {
			ir.Warnings = append(ir.Warnings, Warning{At: key, Code: WarnOverrideUnmatched, Message: "the overrides name an operation that the description does not have"})
			continue
		}
		op := &ir.Operations[i]
		if ov.Enforce != nil {
			switch *ov.Enforce {
			case OperationModeInherit, ModeDetect, ModeEnforce:
				op.Enforce = *ov.Enforce
			default:
				return fmt.Errorf("overrides: %s: enforce must be inherit, detect or enforce, not %q", key, *ov.Enforce)
			}
		}
		for _, po := range ov.Params {
			if err := applyParamOverride(ir, op, po); err != nil {
				return fmt.Errorf("overrides: %s: %w", key, err)
			}
		}
		if ov.Body != nil {
			if err := applyBodyOverride(ir, op, *ov.Body); err != nil {
				return fmt.Errorf("overrides: %s: %w", key, err)
			}
		}
	}
	return nil
}

func applyParamOverride(ir *IR, op *Operation, po ParamOverride) error {
	var target *Param
	if po.In == InForm {
		if op.Body != nil {
			for i := range op.Body.FormFields {
				if op.Body.FormFields[i].Name == po.Name {
					target = &op.Body.FormFields[i]
				}
			}
		}
	} else {
		for i := range op.Params {
			if op.Params[i].In == po.In && op.Params[i].Name == po.Name {
				target = &op.Params[i]
			}
		}
	}
	if target == nil {
		ir.Warnings = append(ir.Warnings, Warning{At: op.Key + " " + po.In + "." + po.Name, Code: WarnOverrideUnmatched, Message: "the overrides name a parameter that the operation does not have"})
		return nil
	}
	rule := &target.ValueRule
	if target.Type == TypeArray && target.Items != nil {
		rule = target.Items
	}
	if po.Required != nil {
		target.Required = *po.Required || target.In == InPath
	}
	if po.Format != nil {
		if *po.Format != "" && formatRegex[*po.Format] == "" && !knownIgnoredFormats[*po.Format] {
			return fmt.Errorf("%s.%s: format %q is not supported", po.In, po.Name, *po.Format)
		}
		rule.Format = *po.Format
	}
	if po.Pattern != nil {
		if *po.Pattern != "" {
			if _, err := convertPattern(*po.Pattern); err != nil {
				return fmt.Errorf("%s.%s: pattern: %w", po.In, po.Name, err)
			}
		}
		rule.Pattern = *po.Pattern
	}
	if po.Enum != nil {
		rule.Enum = append([]string(nil), (*po.Enum)...)
	}
	if po.MinLength != nil {
		if *po.MinLength < 0 {
			return fmt.Errorf("%s.%s: min_length must not be negative", po.In, po.Name)
		}
		v := *po.MinLength
		rule.MinLength = &v
	}
	if po.MaxLength != nil {
		if *po.MaxLength < 1 {
			return fmt.Errorf("%s.%s: max_length must be at least 1", po.In, po.Name)
		}
		v := *po.MaxLength
		rule.MaxLength = &v
		at := op.Key + " " + po.In + "." + po.Name
		if rule != &target.ValueRule {
			at += "[]"
		}
		dropWarnings(ir, at, WarnNoMaxLength)
	}
	if po.Min != nil {
		v := *po.Min
		rule.Min = &v
	}
	if po.Max != nil {
		v := *po.Max
		rule.Max = &v
	}
	if po.Skip != nil {
		target.Skip = *po.Skip
	}
	return nil
}

func applyBodyOverride(ir *IR, op *Operation, bo BodyOverride) error {
	if op.Body == nil {
		ir.Warnings = append(ir.Warnings, Warning{At: op.Key + " body", Code: WarnOverrideUnmatched, Message: "the overrides change a request body that the operation does not have"})
		return nil
	}
	if bo.Required != nil {
		op.Body.Required = *bo.Required
	}
	if bo.MaxBytes != nil {
		if *bo.MaxBytes < 1 || *bo.MaxBytes > maxBodyBytes {
			return fmt.Errorf("body.max_bytes must be between 1 and %d", maxBodyBytes)
		}
		op.Body.MaxBytes = *bo.MaxBytes
		dropWarnings(ir, op.Key+" body", WarnNoMaxBodyBytes)
	}
	if bo.RequireContentLength != nil {
		op.Body.RequireContentLength = *bo.RequireContentLength
		if *bo.RequireContentLength {
			dropWarnings(ir, op.Key+" body", WarnBodySizeNotMeasured)
		}
	}
	if bo.ValidateSchema != nil && !*bo.ValidateSchema {
		op.Body.SchemaFile = ""
	}
	return nil
}

// dropWarnings removes the warnings that an override has resolved.
func dropWarnings(ir *IR, at, code string) {
	kept := ir.Warnings[:0]
	for _, w := range ir.Warnings {
		if w.At == at && w.Code == code {
			continue
		}
		kept = append(kept, w)
	}
	ir.Warnings = kept
}

// SetOverridesMode returns the overrides file with policy.mode set to mode.
// The rest of the file, comments included, is kept.
func SetOverridesMode(data []byte, mode string) ([]byte, error) {
	if mode != ModeDetect && mode != ModeEnforce {
		return nil, fmt.Errorf("mode must be detect or enforce, not %q", mode)
	}
	if _, err := ParseOverrides(data); err != nil {
		return nil, err
	}
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("overrides: %w", err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("overrides: the top level must be a mapping")
	}
	policy := mappingValue(root, "policy")
	if policy == nil || policy.Kind != yaml.MappingNode {
		node := &yaml.Node{Kind: yaml.MappingNode}
		if policy != nil {
			*policy = *node
		} else {
			root.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Value: "policy"}, node}, root.Content...)
		}
		policy = mappingValue(root, "policy")
	}
	if value := mappingValue(policy, "mode"); value != nil {
		*value = yaml.Node{Kind: yaml.ScalarNode, Value: mode}
	} else {
		policy.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Value: "mode"}, {Kind: yaml.ScalarNode, Value: mode}}, policy.Content...)
	}
	return marshalYAML(&doc)
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
