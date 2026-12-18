package openapirules

import (
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"tukuyomi/internal/wafengine"
)

// DefaultPolicy is the policy used where the overrides set nothing.
func DefaultPolicy() Policy {
	return Policy{
		Mode:                ModeDetect,
		UnknownEndpoint:     ActionDeny,
		UnknownMethod:       ActionDeny,
		UnknownQueryParam:   ActionDeny,
		UndeclaredBody:      ActionDeny,
		DefaultMaxLength:    maxRuneRepeat,
		DefaultMaxBodyBytes: 8192,
		TrailingSlash:       TrailingSlashStrict,
		AllowHeadForGet:     true,
		RuleIDBase:          60000,
		CRSExclusionTags:    []string{"OWASP_CRS"},
	}
}

// methodOrder fixes the order of operations within a path.
var methodOrder = []string{
	http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete,
	http.MethodOptions, http.MethodHead, http.MethodPatch, http.MethodTrace,
}

var (
	queryNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	groupNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	methodPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
	pathParamPattern  = regexp.MustCompile(`\{[^}]*\}`)
)

// Normalized is the result of the normalize stage: the IR and the JSON
// Schema documents for request bodies, keyed by Body.SchemaFile.
type Normalized struct {
	IR      *IR
	Schemas map[string]map[string]any
}

type normalizer struct {
	doc         *openapi3.T
	policy      Policy
	warnings    []Warning
	schemas     map[string]map[string]any
	schemaNames map[string]bool
}

// Normalize builds the IR from a loaded description.
func Normalize(l *Loaded, policy Policy) (*Normalized, error) {
	n := &normalizer{
		doc:         l.Doc,
		policy:      policy,
		warnings:    append([]Warning(nil), l.Warnings...),
		schemas:     map[string]map[string]any{},
		schemaNames: map[string]bool{},
	}
	ir := &IR{
		IRVersion: IRVersion,
		Source: Source{
			Format: l.Format,
			SHA256: l.SHA256,
		},
		Policy: policy,
	}
	if l.Doc.Info != nil {
		ir.Source.Title = l.Doc.Info.Title
		ir.Source.Version = l.Doc.Info.Version
	}
	ir.ScopePrefix = n.scopePrefix()

	if l.Doc.Paths != nil {
		paths := l.Doc.Paths.Map()
		keys := make([]string, 0, len(paths))
		for k := range paths {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, p := range keys {
			item := paths[p]
			if item == nil {
				continue
			}
			ops, err := n.pathOperations(p, item)
			if err != nil {
				return nil, err
			}
			ir.Operations = append(ir.Operations, ops...)
		}
	}
	ir.Warnings = n.warnings
	return &Normalized{IR: ir, Schemas: n.schemas}, nil
}

func (n *normalizer) warn(at, code, message string) {
	n.warnings = append(n.warnings, Warning{At: at, Code: code, Message: message})
}

func (n *normalizer) warnApplied(at, code string, applied int, message string) {
	v := applied
	n.warnings = append(n.warnings, Warning{At: at, Code: code, Applied: &v, Message: message})
}

// scopePrefix takes the path part of the server URLs. Swagger 2.0 basePath
// arrives here as a server URL after conversion.
func (n *normalizer) scopePrefix() string {
	var prefixes []string
	seen := map[string]bool{}
	for _, s := range n.doc.Servers {
		if s == nil {
			continue
		}
		raw := s.URL
		for name, v := range s.Variables {
			token := "{" + name + "}"
			if v != nil && strings.Contains(raw, token) {
				raw = strings.ReplaceAll(raw, token, v.Default)
			}
		}
		if strings.ContainsAny(raw, "{}") {
			n.warn("servers", WarnServerVariable, fmt.Sprintf("server URL %q has a variable without a default; it is ignored", s.URL))
			continue
		}
		if raw != s.URL {
			n.warn("servers", WarnServerVariable, fmt.Sprintf("server URL %q uses the default values of its variables", s.URL))
		}
		p := raw
		if u, err := url.Parse(raw); err == nil && (u.Scheme != "" || u.Host != "") {
			p = u.Path
		}
		p = cleanPrefix(p)
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	for _, item := range n.pathItemsWithServers() {
		n.warn(item, WarnServersIgnored, "servers on a path or an operation are ignored; the top-level servers set the scope")
	}
	prefix := ""
	if len(prefixes) > 0 {
		prefix = prefixes[0]
	}
	if len(prefixes) > 1 {
		n.warn("servers", WarnMultipleServerPaths, fmt.Sprintf("servers use different paths %q; %q is used as the scope", prefixes, prefix))
	}
	if prefix == "" {
		n.warn("servers", WarnScopeIsRoot, "the scope is the whole site; with unknown_endpoint set to deny, every path missing from the description is rejected")
	}
	return prefix
}

func (n *normalizer) pathItemsWithServers() []string {
	var out []string
	if n.doc.Paths == nil {
		return nil
	}
	for p, item := range n.doc.Paths.Map() {
		if item == nil {
			continue
		}
		if len(item.Servers) > 0 {
			out = append(out, p)
		}
		for method, op := range item.Operations() {
			if op != nil && op.Servers != nil && len(*op.Servers) > 0 {
				out = append(out, method+" "+p)
			}
		}
	}
	sort.Strings(out)
	return out
}

func cleanPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "/" {
		return ""
	}
	return p
}

// pathPart is a literal piece of a path template or one {name}.
type pathPart struct {
	literal string
	param   string
}

// parsePathTemplate splits a path template into literal text and
// parameters. Literal text may hold the characters RFC 3986 allows in a path
// segment and characters outside ASCII; a percent sign is rejected because
// Coraza matches the decoded path.
func parsePathTemplate(p string) ([]pathPart, error) {
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("path %q does not start with /", p)
	}
	var parts []pathPart
	var lit strings.Builder
	for i := 0; i < len(p); {
		c := p[i]
		switch {
		case c == '{':
			end := strings.IndexByte(p[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("path %q has an unclosed {", p)
			}
			name := p[i+1 : i+end]
			if name == "" || strings.ContainsAny(name, "{/") {
				return nil, fmt.Errorf("path %q has an invalid parameter", p)
			}
			if lit.Len() > 0 {
				parts = append(parts, pathPart{literal: lit.String()})
				lit.Reset()
			}
			parts = append(parts, pathPart{param: name})
			i += end + 1
		case c == '}':
			return nil, fmt.Errorf("path %q has a stray }", p)
		case c >= 0x80:
			lit.WriteByte(c)
			i++
		case isPathLiteralByte(c):
			lit.WriteByte(c)
			i++
		default:
			return nil, fmt.Errorf("path %q has the character %q, which the rules do not support", p, string(c))
		}
	}
	if lit.Len() > 0 {
		parts = append(parts, pathPart{literal: lit.String()})
	}
	return parts, nil
}

func isPathLiteralByte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0
}

func specificity(p string) int {
	count := 0
	for _, seg := range strings.Split(p, "/") {
		if seg != "" && !strings.Contains(seg, "{") {
			count++
		}
	}
	return count
}

// literalLength is the length of the path template without its parameters.
func literalLength(p string) int {
	n := len(p)
	for _, m := range pathParamPattern.FindAllString(p, -1) {
		n -= len(m)
	}
	return n
}

func sortedMethods(ops map[string]*openapi3.Operation) []string {
	rank := map[string]int{}
	for i, m := range methodOrder {
		rank[m] = i + 1
	}
	methods := make([]string, 0, len(ops))
	for m, op := range ops {
		if op != nil {
			methods = append(methods, m)
		}
	}
	sort.Slice(methods, func(i, j int) bool {
		ri, rj := rank[methods[i]], rank[methods[j]]
		if ri == 0 {
			ri = len(methodOrder) + 1
		}
		if rj == 0 {
			rj = len(methodOrder) + 1
		}
		if ri != rj {
			return ri < rj
		}
		return methods[i] < methods[j]
	})
	return methods
}

func (n *normalizer) pathOperations(p string, item *openapi3.PathItem) ([]Operation, error) {
	parts, err := parsePathTemplate(p)
	if err != nil {
		n.warn(p, WarnUnsupportedPath, err.Error()+"; the path is left out of the rules")
		return nil, nil
	}
	ops := item.Operations()
	var out []Operation
	for _, method := range sortedMethods(ops) {
		op := ops[method]
		method = strings.ToUpper(method)
		key := method + " " + p
		if !methodPattern.MatchString(method) {
			n.warn(key, WarnUnsupportedPath, "the method name is not supported; the operation is left out of the rules")
			continue
		}
		o := Operation{
			Key:         key,
			OperationID: op.OperationID,
			Method:      method,
			Path:        p,
			Specificity: specificity(p),
			Enforce:     OperationModeInherit,
		}
		n.operationParams(&o, parts, item.Parameters, op.Parameters)
		if op.RequestBody != nil && op.RequestBody.Value != nil {
			o.Body = n.requestBody(&o, op.RequestBody.Value)
		}
		o.Security = n.security(key, op)
		out = append(out, o)
	}
	return out, nil
}

var inOrder = map[string]int{InPath: 0, InQuery: 1, InHeader: 2, InCookie: 3}

func (n *normalizer) operationParams(o *Operation, parts []pathPart, pathParams, opParams openapi3.Parameters) {
	merged := map[string]*openapi3.Parameter{}
	for _, list := range []openapi3.Parameters{pathParams, opParams} {
		for _, ref := range list {
			if ref == nil || ref.Value == nil {
				continue
			}
			merged[ref.Value.In+"\x00"+ref.Value.Name] = ref.Value
		}
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := merged[keys[i]], merged[keys[j]]
		if inOrder[a.In] != inOrder[b.In] {
			return inOrder[a.In] < inOrder[b.In]
		}
		return a.Name < b.Name
	})

	declared := map[string]bool{}
	for _, k := range keys {
		p := merged[k]
		if p.In == InPath {
			declared[p.Name] = true
		}
	}
	for _, part := range parts {
		if part.param != "" && !declared[part.param] {
			at := o.Key + " path." + part.param
			n.warn(at, WarnUntypedParam, "the path parameter is not declared; it is checked as a string")
			merged["path\x00"+part.param] = &openapi3.Parameter{In: InPath, Name: part.param, Required: true}
			keys = append([]string{"path\x00" + part.param}, keys...)
		}
	}

	aliases := map[string]bool{}
	for _, k := range keys {
		p := merged[k]
		at := o.Key + " " + p.In + "." + p.Name
		switch p.In {
		case InPath:
		case InQuery, InCookie:
			if !queryNamePattern.MatchString(p.Name) {
				n.warn(at, WarnUnsupportedName, "the name has characters the rules do not support; the parameter is not checked")
				if p.In == InQuery {
					o.QueryOpen = true
				}
				continue
			}
		case InHeader:
			switch http.CanonicalHeaderKey(p.Name) {
			case "Accept", "Content-Type", "Authorization":
				// OpenAPI ignores these header parameters.
				continue
			}
			if !headerNamePattern.MatchString(p.Name) {
				n.warn(at, WarnUnsupportedName, "the name has characters the rules do not support; the parameter is not checked")
				continue
			}
		default:
			continue
		}
		param := Param{In: p.In, Name: p.Name, Required: p.Required || p.In == InPath}
		if p.In == InPath {
			param.Key = pathParamKey(p.Name, aliases)
			if param.Key != p.Name {
				n.warn(at, WarnPathParamRenamed, fmt.Sprintf("the rule refers to the parameter as %q because %q cannot name a group in a regular expression", param.Key, p.Name))
			}
		}
		n.paramSchema(o, &param, p, at)
		o.Params = append(o.Params, param)
	}
}

func pathParamKey(name string, used map[string]bool) string {
	key := name
	if !groupNamePattern.MatchString(name) {
		var b strings.Builder
		for _, r := range name {
			if r < 0x80 && (r == '_' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		key = b.String()
		if len(key) > 60 {
			key = key[:60]
		}
	}
	base := key
	for i := 2; used[key]; i++ {
		key = fmt.Sprintf("%s_%d", base, i)
	}
	used[key] = true
	return key
}

func (n *normalizer) paramSchema(o *Operation, param *Param, p *openapi3.Parameter, at string) {
	var schema *openapi3.Schema
	if p.Schema != nil {
		schema = p.Schema.Value
	}
	if schema == nil && len(p.Content) > 0 {
		n.warn(at, WarnUnsupportedStyle, "parameters with content are checked as strings")
	}
	if schema == nil {
		if p.Content == nil && p.In != InPath {
			n.warn(at, WarnUntypedParam, "the parameter has no schema; it is checked as a string")
		}
		param.ValueRule = n.defaultString(at)
		return
	}
	typ := schemaType(schema)
	style := p.Style
	explode := p.Explode == nil || *p.Explode
	if p.In == InQuery && style == "deepObject" {
		n.warn(at, WarnUnsupportedStyle, "deepObject parameters cannot be listed; unknown query parameters are not checked for this operation")
		o.QueryOpen = true
		param.Skip = true
		param.Type = TypeString
		return
	}
	if typ == "object" {
		n.warn(at, WarnUnsupportedStyle, "object parameters are checked as strings")
		if p.In == InQuery && explode {
			n.warn(at, WarnUnsupportedStyle, "an exploded object adds query parameters that cannot be listed; unknown query parameters are not checked for this operation")
			o.QueryOpen = true
		}
		param.ValueRule = n.defaultString(at)
		return
	}
	if typ == TypeArray {
		queryList := (p.In == InQuery || p.In == InCookie) && (style == "" || style == "form") && explode
		if !queryList || p.In == InCookie {
			n.warn(at, WarnUnsupportedStyle, "this array style is checked as one string")
			param.ValueRule = n.defaultString(at)
			return
		}
		param.Type = TypeArray
		if schema.Items != nil && schema.Items.Value != nil {
			item := n.valueRule(schema.Items.Value, at+"[]")
			param.Items = &item
		} else {
			item := n.defaultString(at + "[]")
			param.Items = &item
		}
		if schema.MaxItems != nil {
			v := clampInt(*schema.MaxItems)
			param.MaxItems = &v
		}
		return
	}
	param.ValueRule = n.valueRule(schema, at)
}

func (n *normalizer) defaultString(at string) ValueRule {
	v := n.policy.DefaultMaxLength
	n.warnApplied(at, WarnNoMaxLength, v, "no maxLength; the default maximum length is applied")
	return ValueRule{Type: TypeString, MaxLength: &v}
}

// schemaType returns the single type of a schema, ignoring "null". Schemas
// that allow several types return "".
func schemaType(s *openapi3.Schema) string {
	if s == nil || s.Type == nil {
		return ""
	}
	var types []string
	for _, t := range s.Type.Slice() {
		if t != "null" {
			types = append(types, t)
		}
	}
	if len(types) == 1 {
		return types[0]
	}
	return ""
}

func (n *normalizer) valueRule(s *openapi3.Schema, at string) ValueRule {
	typ := schemaType(s)
	var enum []string
	seen := map[string]bool{}
	for _, e := range s.Enum {
		if e == nil {
			continue
		}
		v := enumString(e)
		if !seen[v] {
			seen[v] = true
			enum = append(enum, v)
		}
	}
	if typ == "" {
		if len(enum) == 0 {
			n.warn(at, WarnUntypedParam, "the schema has no single type; it is checked as a string")
		}
		typ = TypeString
	}
	if typ != TypeString && typ != TypeInteger && typ != TypeNumber && typ != TypeBoolean {
		n.warn(at, WarnUnsupportedStyle, fmt.Sprintf("type %q is checked as a string", typ))
		typ = TypeString
	}
	v := ValueRule{Type: typ, Enum: enum}
	switch typ {
	case TypeInteger:
		if s.Format == "int32" || s.Format == "int64" {
			v.Format = s.Format
		}
		v.Min, v.Max = integerBounds(s)
	case TypeNumber:
		if s.Min != nil || s.Max != nil || s.ExclusiveMin.IsSet() || s.ExclusiveMax.IsSet() {
			n.warn(at, WarnNumberRangeNotEnforced, "the range of a number with a fraction is not checked; only its form is")
		}
	case TypeString:
		n.stringRule(&v, s, at)
	}
	return v
}

func (n *normalizer) stringRule(v *ValueRule, s *openapi3.Schema, at string) {
	if s.Format != "" {
		switch {
		case formatRegex[s.Format] != "", knownIgnoredFormats[s.Format]:
			v.Format = s.Format
		default:
			n.warn(at, WarnUnknownFormat, fmt.Sprintf("format %q is not checked", s.Format))
		}
	}
	if s.Pattern != "" {
		if _, err := convertPattern(s.Pattern); err != nil {
			n.warn(at, WarnPatternNotRE2, fmt.Sprintf("the pattern cannot be used with Go's RE2 engine and is not checked: %v", err))
		} else {
			v.Pattern = s.Pattern
		}
	}
	if s.MinLength > 0 {
		m := clampInt(s.MinLength)
		v.MinLength = &m
	}
	if s.MaxLength != nil {
		m := clampInt(*s.MaxLength)
		v.MaxLength = &m
		return
	}
	if len(v.Enum) > 0 || formatMaxLength[v.Format] > 0 {
		return
	}
	m := n.policy.DefaultMaxLength
	v.MaxLength = &m
	n.warnApplied(at, WarnNoMaxLength, m, "no maxLength; the default maximum length is applied")
}

func clampInt(v uint64) int {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(v)
}

// integerBounds converts the bounds of an integer schema to inclusive
// integers. Bounds beyond int64 are dropped.
func integerBounds(s *openapi3.Schema) (*int64, *int64) {
	var lo, hi *int64
	set := func(f float64, up bool) *int64 {
		if math.IsNaN(f) || math.Abs(f) >= 9.2e18 {
			return nil
		}
		var v int64
		if up {
			v = int64(math.Ceil(f))
		} else {
			v = int64(math.Floor(f))
		}
		return &v
	}
	if s.Min != nil {
		if s.ExclusiveMin.IsTrue() {
			if b := set(*s.Min, false); b != nil {
				*b++
				lo = b
			}
		} else {
			lo = set(*s.Min, true)
		}
	}
	if s.ExclusiveMin.Value != nil {
		if b := set(*s.ExclusiveMin.Value, false); b != nil {
			*b++
			if lo == nil || *b > *lo {
				lo = b
			}
		}
	}
	if s.Max != nil {
		if s.ExclusiveMax.IsTrue() {
			if b := set(*s.Max, true); b != nil {
				*b--
				hi = b
			}
		} else {
			hi = set(*s.Max, false)
		}
	}
	if s.ExclusiveMax.Value != nil {
		if b := set(*s.ExclusiveMax.Value, true); b != nil {
			*b--
			if hi == nil || *b < *hi {
				hi = b
			}
		}
	}
	return lo, hi
}

func enumString(e any) string {
	switch t := e.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return fmt.Sprint(t)
	}
}

// Media type classes.
const (
	mediaJSON = iota
	mediaForm
	mediaMultipart
	mediaOther
)

func mediaClass(ct string) int {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(ct))
	}
	switch {
	case mt == "application/json", strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"):
		return mediaJSON
	case mt == "application/x-www-form-urlencoded":
		return mediaForm
	case mt == "multipart/form-data":
		return mediaMultipart
	default:
		return mediaOther
	}
}

func (n *normalizer) requestBody(o *Operation, rb *openapi3.RequestBody) *Body {
	at := o.Key + " body"
	body := &Body{Required: rb.Required, MaxBytes: n.policy.DefaultMaxBodyBytes}
	n.warnApplied(at, WarnNoMaxBodyBytes, body.MaxBytes, "OpenAPI has no body size limit; the default maximum body size is applied")
	types := make([]string, 0, len(rb.Content))
	for ct := range rb.Content {
		types = append(types, strings.ToLower(strings.TrimSpace(ct)))
	}
	sort.Strings(types)
	body.ContentTypes = types

	var jsonDone, formDone bool
	for _, ct := range types {
		media := rb.Content.Get(ct)
		var schema *openapi3.SchemaRef
		if media != nil {
			schema = media.Schema
		}
		switch mediaClass(ct) {
		case mediaJSON:
			if jsonDone || schema == nil || schema.Value == nil {
				continue
			}
			jsonDone = true
			body.SchemaFile = n.bodySchema(o, schema)
		case mediaForm:
			if formDone || schema == nil || schema.Value == nil {
				continue
			}
			formDone = true
			n.formFields(o, body, schema.Value)
		case mediaMultipart:
			n.warn(at, WarnBodyNotValidated, fmt.Sprintf("%s bodies are checked for type and size only", ct))
		default:
			n.warn(at, WarnBodyNotValidated, fmt.Sprintf("%s bodies are checked for type and size only", ct))
			if !wafengine.RequestBodyContentTypeSupported([]string{ct}) {
				n.warn(at, WarnBodySizeNotMeasured, fmt.Sprintf("the WAF cannot measure %s bodies without Content-Length. Set body.require_content_length to true to enforce max_bytes", ct))
			}
		}
	}
	return body
}

func (n *normalizer) formFields(o *Operation, body *Body, s *openapi3.Schema) {
	at := o.Key + " body"
	required := map[string]bool{}
	for _, r := range s.Required {
		required[r] = true
	}
	names := make([]string, 0, len(s.Properties))
	for name := range s.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ref := s.Properties[name]
		fat := at + "." + name
		if !queryNamePattern.MatchString(name) {
			n.warn(fat, WarnUnsupportedName, "the field name has characters the rules do not support; the field is not checked")
			continue
		}
		f := Param{In: InForm, Name: name, Required: required[name]}
		if ref == nil || ref.Value == nil {
			f.ValueRule = n.defaultString(fat)
		} else if schemaType(ref.Value) == TypeArray {
			f.Type = TypeArray
			if ref.Value.Items != nil && ref.Value.Items.Value != nil {
				item := n.valueRule(ref.Value.Items.Value, fat+"[]")
				f.Items = &item
			} else {
				item := n.defaultString(fat + "[]")
				f.Items = &item
			}
			if ref.Value.MaxItems != nil {
				v := clampInt(*ref.Value.MaxItems)
				f.MaxItems = &v
			}
		} else {
			f.ValueRule = n.valueRule(ref.Value, fat)
		}
		body.FormFields = append(body.FormFields, f)
	}
	if s.AdditionalProperties.Has != nil && !*s.AdditionalProperties.Has {
		body.FormClosed = true
	} else {
		n.warn(at, WarnOpenObject, "the form accepts fields that are not listed (additionalProperties is not false)")
	}
}

var schemaSlugPattern = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

func (n *normalizer) schemaFileName(o *Operation) string {
	base := o.OperationID
	if base == "" {
		base = o.Method + "-" + o.Path
	}
	base = strings.Trim(schemaSlugPattern.ReplaceAllString(base, "-"), "-")
	if base == "" {
		base = "body"
	}
	if len(base) > 80 {
		base = base[:80]
	}
	name := base
	for i := 2; n.schemaNames[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	n.schemaNames[name] = true
	return "schemas/" + name + ".json"
}

func (n *normalizer) security(key string, op *openapi3.Operation) []Alternative {
	reqs := n.doc.Security
	if op.Security != nil {
		reqs = *op.Security
	}
	if len(reqs) == 0 {
		return nil
	}
	var alts []Alternative
	for _, req := range reqs {
		if len(req) == 0 {
			// An empty requirement makes authentication optional.
			return nil
		}
		names := make([]string, 0, len(req))
		for name := range req {
			names = append(names, name)
		}
		sort.Strings(names)
		var alt Alternative
		for _, name := range names {
			cred, ok := n.credential(name)
			if !ok {
				n.warn(key+" security", WarnSecurityNotChecked, fmt.Sprintf("security scheme %q is not supported; the presence of credentials is not checked for this operation", name))
				return nil
			}
			alt.Credentials = append(alt.Credentials, cred)
		}
		alts = append(alts, alt)
	}
	if len(alts) > 1 {
		for _, alt := range alts {
			if len(alt.Credentials) != 1 {
				n.warn(key+" security", WarnSecurityNotChecked, "alternatives that need several credentials together are not supported; the presence of credentials is not checked for this operation")
				return nil
			}
		}
	}
	return alts
}

func (n *normalizer) credential(name string) (Credential, bool) {
	if n.doc.Components == nil {
		return Credential{}, false
	}
	ref := n.doc.Components.SecuritySchemes[name]
	if ref == nil || ref.Value == nil {
		return Credential{}, false
	}
	s := ref.Value
	switch s.Type {
	case "apiKey":
		switch s.In {
		case InHeader:
			if headerNamePattern.MatchString(s.Name) {
				return Credential{Scheme: name, In: InHeader, Name: s.Name}, true
			}
		case InQuery, InCookie:
			if queryNamePattern.MatchString(s.Name) {
				return Credential{Scheme: name, In: s.In, Name: s.Name}, true
			}
		}
	case "http":
		return Credential{Scheme: name, In: InHeader, Name: "Authorization"}, true
	}
	return Credential{}, false
}
