package openapirules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// maxInlineSchemaDepth stops a schema that refers back to itself through a
// reference that is not a named component.
const maxInlineSchemaDepth = 64

var defNamePattern = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// schemaConverter turns an OpenAPI schema into a JSON Schema (draft
// 2020-12) document for Coraza's @validateSchema. Named components become
// entries under $defs, so recursive schemas stay finite.
type schemaConverter struct {
	n        *normalizer
	at       string
	defs     map[string]any
	refNames map[string]string
	used     map[string]bool
}

func (n *normalizer) bodySchema(o *Operation, ref *openapi3.SchemaRef) string {
	c := &schemaConverter{
		n:        n,
		at:       o.Key + " body",
		defs:     map[string]any{},
		refNames: map[string]string{},
		used:     map[string]bool{},
	}
	root := c.convert(ref, "", 0)
	doc := map[string]any{}
	if m, ok := root.(map[string]any); ok {
		for k, v := range m {
			doc[k] = v
		}
	}
	if len(c.defs) > 0 {
		doc["$defs"] = c.defs
	}
	file := n.schemaFileName(o)
	n.schemas[file] = doc
	return file
}

// componentRef reports whether ref names a whole schema component, either
// in this document or in another uploaded file.
func componentRef(ref string) bool {
	_, frag, _ := strings.Cut(ref, "#")
	parts := strings.Split(strings.TrimPrefix(frag, "/"), "/")
	switch {
	case len(parts) == 3 && parts[0] == "components" && parts[1] == "schemas":
		return true
	case len(parts) == 2 && parts[0] == "definitions":
		return true
	case len(parts) == 2 && parts[0] == "$defs":
		return true
	}
	return false
}

func (c *schemaConverter) defName(ref string) string {
	if name, ok := c.refNames[ref]; ok {
		return name
	}
	_, frag, _ := strings.Cut(ref, "#")
	base := frag[strings.LastIndex(frag, "/")+1:]
	base = strings.Trim(defNamePattern.ReplaceAllString(base, "_"), "_")
	if base == "" {
		base = "schema"
	}
	name := base
	for i := 2; c.used[name]; i++ {
		name = fmt.Sprintf("%s_%d", base, i)
	}
	c.used[name] = true
	c.refNames[ref] = name
	return name
}

func (c *schemaConverter) loc(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}

func (c *schemaConverter) warnAt(loc string) string {
	if loc == "" {
		return c.at
	}
	return c.at + "." + loc
}

func (c *schemaConverter) convert(ref *openapi3.SchemaRef, loc string, depth int) any {
	if ref == nil || ref.Value == nil {
		return map[string]any{}
	}
	if ref.Ref != "" && componentRef(ref.Ref) {
		name := c.defName(ref.Ref)
		if _, done := c.defs[name]; !done {
			c.defs[name] = map[string]any{}
			c.defs[name] = c.convertSchema(ref.Value, name, 0)
		}
		return map[string]any{"$ref": "#/$defs/" + name}
	}
	if depth > maxInlineSchemaDepth {
		c.n.warn(c.warnAt(loc), WarnUnsupportedStyle, "the schema nests too deeply; this part is not checked")
		return map[string]any{}
	}
	return c.convertSchema(ref.Value, loc, depth)
}

func (c *schemaConverter) convertList(refs openapi3.SchemaRefs, loc string, depth int) []any {
	out := make([]any, 0, len(refs))
	for i, r := range refs {
		out = append(out, c.convert(r, fmt.Sprintf("%s[%d]", loc, i), depth+1))
	}
	return out
}

func (c *schemaConverter) convertMap(m openapi3.Schemas, loc string, depth int) map[string]any {
	out := make(map[string]any, len(m))
	for _, k := range sortedSchemaKeys(m) {
		out[k] = c.convert(m[k], c.loc(loc, k), depth+1)
	}
	return out
}

func sortedSchemaKeys(m openapi3.Schemas) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (c *schemaConverter) convertSchema(s *openapi3.Schema, loc string, depth int) map[string]any {
	out := map[string]any{}
	typ := schemaType(s)

	if s.Type != nil && len(s.Type.Slice()) > 0 {
		types := append([]string(nil), s.Type.Slice()...)
		if s.Nullable && !s.Type.IncludesNull() {
			types = append(types, "null")
		}
		if len(types) == 1 {
			out["type"] = types[0]
		} else {
			out["type"] = types
		}
	}
	if len(s.Enum) > 0 {
		enum := append([]any(nil), s.Enum...)
		if s.Nullable && !containsNil(enum) {
			enum = append(enum, nil)
		}
		out["enum"] = enum
	}
	if s.Const != nil {
		out["const"] = s.Const
	}

	if len(s.AllOf) > 0 {
		out["allOf"] = c.convertList(s.AllOf, c.loc(loc, "allOf"), depth)
	}
	if len(s.AnyOf) > 0 {
		out["anyOf"] = c.convertList(s.AnyOf, c.loc(loc, "anyOf"), depth)
	}
	if len(s.OneOf) > 0 {
		out["oneOf"] = c.convertList(s.OneOf, c.loc(loc, "oneOf"), depth)
	}
	if s.Not != nil {
		out["not"] = c.convert(s.Not, c.loc(loc, "not"), depth+1)
	}
	if s.If != nil {
		out["if"] = c.convert(s.If, c.loc(loc, "if"), depth+1)
	}
	if s.Then != nil {
		out["then"] = c.convert(s.Then, c.loc(loc, "then"), depth+1)
	}
	if s.Else != nil {
		out["else"] = c.convert(s.Else, c.loc(loc, "else"), depth+1)
	}

	c.numberKeywords(out, s)
	c.stringKeywords(out, s, typ, loc)
	c.arrayKeywords(out, s, loc, depth)
	c.objectKeywords(out, s, typ, loc, depth)
	return out
}

func containsNil(values []any) bool {
	for _, v := range values {
		if v == nil {
			return true
		}
	}
	return false
}

func (c *schemaConverter) numberKeywords(out map[string]any, s *openapi3.Schema) {
	if s.Min != nil {
		if s.ExclusiveMin.IsTrue() {
			out["exclusiveMinimum"] = *s.Min
		} else {
			out["minimum"] = *s.Min
		}
	}
	if s.ExclusiveMin.Value != nil {
		out["exclusiveMinimum"] = *s.ExclusiveMin.Value
	}
	if s.Max != nil {
		if s.ExclusiveMax.IsTrue() {
			out["exclusiveMaximum"] = *s.Max
		} else {
			out["maximum"] = *s.Max
		}
	}
	if s.ExclusiveMax.Value != nil {
		out["exclusiveMaximum"] = *s.ExclusiveMax.Value
	}
	if s.MultipleOf != nil {
		out["multipleOf"] = *s.MultipleOf
	}
}

func (c *schemaConverter) stringKeywords(out map[string]any, s *openapi3.Schema, typ, loc string) {
	if s.MinLength > 0 {
		out["minLength"] = s.MinLength
	}
	pattern := ""
	if s.Pattern != "" {
		if _, err := regexp.Compile(s.Pattern); err != nil {
			c.n.warn(c.warnAt(loc), WarnPatternNotRE2, fmt.Sprintf("the pattern cannot be used with Go's RE2 engine and is not checked: %v", err))
		} else {
			pattern = s.Pattern
			out["pattern"] = pattern
		}
	}
	if s.Format != "" {
		out["format"] = s.Format
		// @validateSchema treats format as an annotation only, so known
		// formats are also expressed as a pattern.
		if re, ok := formatRegex[s.Format]; ok {
			formatPattern := "^(?:" + re + ")$"
			if pattern == "" {
				out["pattern"] = formatPattern
			} else {
				allOf, _ := out["allOf"].([]any)
				out["allOf"] = append(allOf, map[string]any{"pattern": formatPattern})
			}
		} else if !knownIgnoredFormats[s.Format] {
			c.n.warn(c.warnAt(loc), WarnUnknownFormat, fmt.Sprintf("format %q is not checked", s.Format))
		}
	}
	if s.MaxLength != nil {
		out["maxLength"] = *s.MaxLength
		return
	}
	if typ != TypeString || len(s.Enum) > 0 || s.Const != nil || formatMaxLength[s.Format] > 0 {
		return
	}
	m := c.n.policy.DefaultMaxLength
	out["maxLength"] = m
	c.n.warnApplied(c.warnAt(loc), WarnNoMaxLength, m, "no maxLength; the default maximum length is applied")
}

func (c *schemaConverter) arrayKeywords(out map[string]any, s *openapi3.Schema, loc string, depth int) {
	if s.Items != nil {
		out["items"] = c.convert(s.Items, loc+"[]", depth+1)
	}
	if len(s.PrefixItems) > 0 {
		out["prefixItems"] = c.convertList(s.PrefixItems, c.loc(loc, "prefixItems"), depth)
	}
	if s.Contains != nil {
		out["contains"] = c.convert(s.Contains, c.loc(loc, "contains"), depth+1)
	}
	if s.MinItems > 0 {
		out["minItems"] = s.MinItems
	}
	if s.MaxItems != nil {
		out["maxItems"] = *s.MaxItems
	}
	if s.UniqueItems {
		out["uniqueItems"] = true
	}
}

func (c *schemaConverter) objectKeywords(out map[string]any, s *openapi3.Schema, typ, loc string, depth int) {
	if len(s.Properties) > 0 {
		out["properties"] = c.convertMap(s.Properties, loc, depth)
	}
	if len(s.PatternProperties) > 0 {
		out["patternProperties"] = c.convertMap(s.PatternProperties, loc, depth)
	}
	if s.PropertyNames != nil {
		out["propertyNames"] = c.convert(s.PropertyNames, c.loc(loc, "propertyNames"), depth+1)
	}
	var required []string
	for _, name := range s.Required {
		if p := s.Properties[name]; p != nil && p.Value != nil && p.Value.ReadOnly {
			// A read-only property is not sent in a request.
			continue
		}
		required = append(required, name)
	}
	if len(required) > 0 {
		out["required"] = required
	}
	if len(s.DependentRequired) > 0 {
		out["dependentRequired"] = s.DependentRequired
	}
	if s.MinProps > 0 {
		out["minProperties"] = s.MinProps
	}
	if s.MaxProps != nil {
		out["maxProperties"] = *s.MaxProps
	}
	isObject := typ == "object" || len(s.Properties) > 0
	switch {
	case s.AdditionalProperties.Has != nil && !*s.AdditionalProperties.Has:
		out["additionalProperties"] = false
	case s.AdditionalProperties.Schema != nil:
		out["additionalProperties"] = c.convert(s.AdditionalProperties.Schema, c.loc(loc, "additionalProperties"), depth+1)
		if isObject {
			c.n.warn(c.warnAt(loc), WarnOpenObject, "the object accepts properties that are not listed (additionalProperties is not false)")
		}
	default:
		if isObject && len(s.AllOf) == 0 && len(s.AnyOf) == 0 && len(s.OneOf) == 0 {
			c.n.warn(c.warnAt(loc), WarnOpenObject, "the object accepts properties that are not listed (additionalProperties is not false)")
		}
	}
}
