package openapirules

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// HTTP statuses of the generated checks.
const (
	statusBadRequest       = http.StatusBadRequest
	statusNotFound         = http.StatusNotFound
	statusMethodNotAllowed = http.StatusMethodNotAllowed
	statusLengthRequired   = http.StatusLengthRequired
	statusTooLarge         = http.StatusRequestEntityTooLarge
	statusUnsupportedMedia = http.StatusUnsupportedMediaType
)

// RuleTag is set on every generated rule.
const RuleTag = "tukuyomi/openapi"

type emitter struct {
	ir        *IR
	assetDir  string
	alloc     *allocator
	b         strings.Builder
	ruleCount int
	violation string
	done      string
	warnings  []Warning
}

func (e *emitter) line(format string, args ...any) {
	fmt.Fprintf(&e.b, format, args...)
	e.b.WriteByte('\n')
}

// comment writes text as a comment, keeping it on one line.
func (e *emitter) comment(text string) {
	e.line("# %s", oneLine(text))
}

func oneLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 200 {
		// Cut between characters: PostgreSQL refuses broken UTF-8.
		cut := 200
		for !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return strings.TrimSpace(out)
}

// actions builds the action list of a check. In detect mode the check logs
// and passes; in enforce mode it rejects with status. Both modes set the
// violation flag, so the CRS exclusion is skipped for a request that failed
// a check.
func (e *emitter) actions(id int, mode string, status int, msg string, transforms ...string) string {
	return e.chainActions(id, mode, status, msg, transforms...) + "," + e.setViolation()
}

// setViolation is the action that marks the request as having failed a check.
func (e *emitter) setViolation() string {
	return "setvar:'" + e.violation + "=1'"
}

// chainActions builds the action list for the first rule of a chained check.
// Coraza runs setvar as soon as the rule that carries it matches, before the
// rest of the chain is evaluated, so the last rule of the chain has to set
// the violation flag.
func (e *emitter) chainActions(id int, mode string, status int, msg string, transforms ...string) string {
	parts := []string{fmt.Sprintf("id:%d", id), "phase:2", "t:none"}
	for _, t := range transforms {
		parts = append(parts, "t:"+t)
	}
	if mode == ModeEnforce {
		parts = append(parts, "deny", fmt.Sprintf("status:%d", status), "log")
	} else {
		parts = append(parts, "pass", "log")
	}
	parts = append(parts,
		"tag:'"+RuleTag+"'",
		"msg:'OpenAPI: "+msg+"'",
		"logdata:'%{MATCHED_VAR_NAME}'",
	)
	return strings.Join(parts, ",")
}

// policyActions builds the action list of a rule that follows a policy
// setting (deny or log) rather than a check.
func (e *emitter) policyActions(id int, action, mode string, status int, msg string, transforms ...string) string {
	parts := []string{fmt.Sprintf("id:%d", id), "phase:2", "t:none"}
	for _, t := range transforms {
		parts = append(parts, "t:"+t)
	}
	if action == ActionDeny && mode == ModeEnforce {
		parts = append(parts, "deny", fmt.Sprintf("status:%d", status), "log")
	} else {
		parts = append(parts, "pass", "log")
	}
	parts = append(parts, "tag:'"+RuleTag+"'", "msg:'OpenAPI: "+msg+"'", "logdata:'%{REQUEST_METHOD} %{REQUEST_FILENAME}'")
	return strings.Join(parts, ",")
}

func (e *emitter) rule(variables, operator, actions string) {
	e.ruleCount++
	e.line(`SecRule %s "%s" "%s"`, variables, operator, actions)
}

func (e *emitter) chained(variables, operator, transforms string) {
	e.line(`    SecRule %s "%s" "%s"`, variables, operator, transforms)
}

func (e *emitter) action(actions string) {
	e.ruleCount++
	e.line(`SecAction "%s"`, actions)
}

func (e *emitter) marker(name string) {
	e.line("SecMarker %s", name)
}

// pathEntry groups the operations of one path.
type pathEntry struct {
	path string
	ops  []*Operation
}

func (e *emitter) paths() []pathEntry {
	byPath := map[string]*pathEntry{}
	var order []string
	for i := range e.ir.Operations {
		op := &e.ir.Operations[i]
		entry, ok := byPath[op.Path]
		if !ok {
			entry = &pathEntry{path: op.Path}
			byPath[op.Path] = entry
			order = append(order, op.Path)
		}
		entry.ops = append(entry.ops, op)
	}
	// More fixed segments first, so /users/me is tried before /users/{id},
	// then more fixed text, so /files/{name}:cancel is tried before
	// /files/{name}.
	sort.SliceStable(order, func(i, j int) bool {
		si, sj := specificity(order[i]), specificity(order[j])
		if si != sj {
			return si > sj
		}
		li, lj := literalLength(order[i]), literalLength(order[j])
		if li != lj {
			return li > lj
		}
		return order[i] < order[j]
	})
	out := make([]pathEntry, 0, len(order))
	for _, p := range order {
		out = append(out, *byPath[p])
	}
	return out
}

func (e *emitter) emit() error {
	ir := e.ir
	base := ir.Policy.RuleIDBase
	e.violation = fmt.Sprintf("tx.tky_oas%d_violation", base)
	e.done = fmt.Sprintf("TKY_OAS%d_DONE", base)

	e.comment(fmt.Sprintf("tukuyomi OpenAPI allow rules: %s %s", ir.Source.Title, ir.Source.Version))
	e.comment("source sha256: " + ir.Source.SHA256)
	e.comment("generator: " + GeneratorVersion)
	e.comment("mode: " + ir.Policy.Mode)
	e.comment(fmt.Sprintf("rule ids: %d-%d", base, base+ruleIDSpan-1))
	e.comment("This file is generated. Change the overrides and generate it again instead of editing it.")
	e.line("")

	scope, err := restpathLiteral(ir.ScopePrefix)
	if err != nil {
		return fmt.Errorf("scope_prefix: %w", err)
	}

	unknownID, separatorID := 0, 0
	if ir.Policy.UnknownEndpoint != ActionPass {
		var err error
		if unknownID, err = e.alloc.globalID("global | unknown_endpoint"); err != nil {
			return err
		}
		if separatorID, err = e.alloc.globalID("global | encoded_separator"); err != nil {
			return err
		}
		// The path rules below read the decoded path, and @restpath reads the
		// raw one when it holds a "%": an encoded slash or backslash makes them
		// disagree about where the segments are. No operation is declared for
		// such a path, so it is answered like any other unknown endpoint. The
		// escape is read from REQUEST_URI_RAW, because Coraza 3.9.0 decodes
		// REQUEST_URI.
		e.comment("=== an encoded slash or backslash in the path ===")
		e.rule("REQUEST_FILENAME", "@rx "+rxStart+scope+`(?:/|`+rxEnd+")",
			e.policyActions(separatorID, ir.Policy.UnknownEndpoint, ir.Policy.Mode, statusNotFound, "unknown endpoint", "normalisePath")+",chain")
		e.chained("REQUEST_URI_RAW", "@rx (?i)"+rxStart+`[^?]*%(?:2f|5c)`, "t:none")
	}

	for _, entry := range e.paths() {
		if err := e.emitPath(entry, scope); err != nil {
			return err
		}
	}

	if ir.Policy.UnknownEndpoint != ActionPass {
		id := unknownID
		e.comment("=== no path matched ===")
		e.rule("REQUEST_FILENAME", "@rx "+rxStart+scope+`(?:/|`+rxEnd+")",
			e.policyActions(id, ir.Policy.UnknownEndpoint, ir.Policy.Mode, statusNotFound, "unknown endpoint", "normalisePath"))
	}
	e.marker(e.done)
	if e.alloc.overflow {
		e.warnings = append(e.warnings, Warning{At: "rules", Code: WarnRuleIDOverflow, Message: "some rule IDs come from the overflow range because a path or operation block is full"})
	}
	return nil
}

func (e *emitter) emitPath(entry pathEntry, scope string) error {
	ir := e.ir
	parts, err := parsePathTemplate(entry.path)
	if err != nil {
		return err
	}
	keys := map[string]string{}
	for _, op := range entry.ops {
		for _, p := range op.Params {
			if p.In == InPath && p.Key != "" {
				keys[p.Name] = p.Key
			}
		}
	}
	tmpl, err := restpathTemplate(parts, keys, ir.Policy.TrailingSlash)
	if err != nil {
		return err
	}
	pathID, err := e.alloc.pathID("path " + entry.path)
	if err != nil {
		return err
	}
	pathEnd := fmt.Sprintf("TKY_OAS_P%d_END", pathID)

	e.line("")
	e.comment(fmt.Sprintf("=== path %s%s ===", ir.ScopePrefix, entry.path))
	// @rx decides whether the path matches: it means the same in Coraza 3.8.1
	// and in later versions, whose @restpath arguments differ.
	e.rule("REQUEST_FILENAME", "!@rx "+rxStart+scope+restpathPlaceholder.ReplaceAllString(tmpl, `[^?/]+`)+rxEnd,
		fmt.Sprintf("id:%d,phase:2,t:none,t:normalisePath,pass,nolog,skipAfter:%s", pathID, pathEnd))
	if hasPathParam(parts) {
		// Coraza 3.8.2 quotes the fixed text and anchors only the start, so
		// it takes the template as written; the path rule above has checked
		// the end. Coraza 3.8.1 (tukuyomi 1.7.0 Gateways) reads the argument
		// as an expression: there the second rule matches whenever the path
		// rule did and replaces what the first stored, while in 3.8.2 its
		// literal \A never matches a path.
		current := ir.ScopePrefix + restpathLiteralTemplate(parts, keys)
		if err := compilesOnCoraza381(current); err != nil {
			return fmt.Errorf("path %s cannot be read by Gateways that run tukuyomi 1.7.0: %w", entry.path, err)
		}
		argsID, err := e.alloc.pathLevelID("path "+entry.path+" | path parameters", pathID, 90)
		if err != nil {
			return err
		}
		compatID, err := e.alloc.pathLevelID("path "+entry.path+" | path parameters (1.7.0 Gateways)", pathID, 91)
		if err != nil {
			return err
		}
		e.comment("path parameters; the second rule is for Gateways that run tukuyomi 1.7.0")
		e.rule("REQUEST_FILENAME", "@restpath "+current,
			fmt.Sprintf("id:%d,phase:2,t:none,t:normalisePath,pass,nolog", argsID))
		e.rule("REQUEST_FILENAME", "@restpath "+rxStart+scope+tmpl+rxEnd,
			fmt.Sprintf("id:%d,phase:2,t:none,t:normalisePath,pass,nolog", compatID))
	}

	declared := map[string]bool{}
	for _, op := range entry.ops {
		declared[op.Method] = true
	}
	var allowed []string
	for _, op := range entry.ops {
		methods := []string{op.Method}
		if op.Method == http.MethodGet && ir.Policy.AllowHeadForGet && !declared[http.MethodHead] {
			methods = append(methods, http.MethodHead)
		}
		allowed = append(allowed, methods...)
		if err := e.emitOperation(op, pathID, methods); err != nil {
			return err
		}
	}

	if ir.Policy.UnknownMethod != ActionPass {
		id, err := e.alloc.pathLevelID("path "+entry.path+" | method_not_allowed", pathID, 98)
		if err != nil {
			return err
		}
		e.comment("--- the path matched but the method did not ---")
		e.rule("REQUEST_METHOD", "!@rx "+alternation(allowed),
			e.policyActions(id, ir.Policy.UnknownMethod, ir.Policy.Mode, statusMethodNotAllowed, "method not allowed"))
	}
	id, err := e.alloc.pathLevelID("path "+entry.path+" | matched", pathID, 99)
	if err != nil {
		return err
	}
	e.action(fmt.Sprintf("id:%d,phase:2,t:none,pass,nolog,skipAfter:%s", id, e.done))
	e.marker(pathEnd)
	return nil
}

func (e *emitter) effectiveMode(op *Operation) string {
	if op.Enforce == ModeDetect || op.Enforce == ModeEnforce {
		return op.Enforce
	}
	return e.ir.Policy.Mode
}

// paramVar is the SecLang variable that holds a parameter's values.
func paramVar(p Param) string {
	switch p.In {
	case InPath:
		key := p.Key
		if key == "" {
			key = p.Name
		}
		return "ARGS_PATH:" + key
	case InQuery:
		return "ARGS_GET:" + p.Name
	case InHeader:
		return "REQUEST_HEADERS:" + p.Name
	case InCookie:
		return "REQUEST_COOKIES:" + p.Name
	case InForm:
		return "ARGS_POST:" + p.Name
	}
	return ""
}

func credentialVar(c Credential) string {
	switch c.In {
	case InQuery:
		return "ARGS_GET:" + c.Name
	case InCookie:
		return "REQUEST_COOKIES:" + c.Name
	default:
		return "REQUEST_HEADERS:" + c.Name
	}
}

func paramLabel(p Param) string {
	name := p.Name
	if p.In == InPath && p.Key != "" {
		name = p.Key
	}
	return p.In + " " + name
}

type opEmitter struct {
	*emitter
	op   *Operation
	id   int
	mode string
}

func (o *opEmitter) check(name string) (int, error) {
	return o.alloc.checkID("op "+o.op.Key+" | "+name, o.id)
}

func (e *emitter) emitOperation(op *Operation, pathID int, methods []string) error {
	id, err := e.alloc.opID("op "+op.Key, pathID)
	if err != nil {
		return err
	}
	o := &opEmitter{emitter: e, op: op, id: id, mode: e.effectiveMode(op)}
	opEnd := fmt.Sprintf("TKY_OAS_O%d_END", id)

	label := op.Key
	if op.OperationID != "" {
		label += " (" + op.OperationID + ")"
	}
	e.line("")
	e.comment(fmt.Sprintf("--- %s mode=%s ---", label, o.mode))
	methodOp := "!@streq " + methods[0]
	if len(methods) > 1 {
		methodOp = "!@rx " + alternation(methods)
	}
	e.rule("REQUEST_METHOD", methodOp, fmt.Sprintf("id:%d,phase:2,t:none,pass,nolog,skipAfter:%s", id, opEnd))

	steps := []func() error{
		o.security,
		o.required,
		o.unknownQuery,
		o.duplicates,
		o.params,
		o.body,
		o.crsExclusion,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	e.marker(opEnd)
	return nil
}

func (o *opEmitter) security() error {
	alts := o.op.Security
	if len(alts) == 0 {
		return nil
	}
	id, err := o.check("security")
	if err != nil {
		return err
	}
	const msg = "missing credentials"
	if len(alts) == 1 {
		vars := make([]string, 0, len(alts[0].Credentials))
		for _, c := range alts[0].Credentials {
			vars = append(vars, "&"+credentialVar(c))
		}
		o.rule(strings.Join(vars, "|"), "@eq 0", o.actions(id, o.mode, statusBadRequest, msg))
		return nil
	}
	// Several alternatives, each with one credential: reject only when
	// every one of them is missing.
	o.rule("&"+credentialVar(alts[0].Credentials[0]), "@eq 0", o.chainActions(id, o.mode, statusBadRequest, msg)+",chain")
	for i := 1; i < len(alts); i++ {
		tail := "t:none,chain"
		if i == len(alts)-1 {
			tail = "t:none," + o.setViolation()
		}
		o.chained("&"+credentialVar(alts[i].Credentials[0]), "@eq 0", tail)
	}
	return nil
}

func (o *opEmitter) required() error {
	var vars []string
	for _, p := range o.op.Params {
		if p.Required && !p.Skip && p.In != InPath {
			vars = append(vars, "&"+paramVar(p))
		}
	}
	if len(vars) == 0 {
		return nil
	}
	id, err := o.check("required")
	if err != nil {
		return err
	}
	o.rule(strings.Join(vars, "|"), "@eq 0", o.actions(id, o.mode, statusBadRequest, "missing required parameter"))
	return nil
}

// queryNames lists the query parameter names the operation accepts.
func (o *opEmitter) queryNames() []string {
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, p := range o.op.Params {
		if p.In == InQuery {
			add(p.Name)
		}
	}
	for _, alt := range o.op.Security {
		for _, c := range alt.Credentials {
			if c.In == InQuery {
				add(c.Name)
			}
		}
	}
	sort.Strings(names)
	return names
}

func (o *opEmitter) unknownQueryChecked() bool {
	return o.ir.Policy.UnknownQueryParam != ActionPass && !o.op.QueryOpen
}

func (o *opEmitter) unknownQuery() error {
	if !o.unknownQueryChecked() {
		return nil
	}
	id, err := o.check("unknown_query")
	if err != nil {
		return err
	}
	mode := o.mode
	if o.ir.Policy.UnknownQueryParam == ActionLog {
		mode = ModeDetect
	}
	acts := o.actions(id, mode, statusBadRequest, "unknown query parameter")
	names := o.queryNames()
	if len(names) == 0 {
		o.rule("ARGS_GET_NAMES", "@unconditionalMatch", acts)
		return nil
	}
	o.rule("ARGS_GET_NAMES", "!@rx "+alternation(names), acts)
	return nil
}

func (o *opEmitter) duplicates() error {
	var vars []string
	for _, p := range o.op.Params {
		if p.In == InQuery && p.Type != TypeArray && !p.Skip {
			vars = append(vars, "&"+paramVar(p))
		}
	}
	if len(vars) == 0 {
		return nil
	}
	id, err := o.check("duplicate")
	if err != nil {
		return err
	}
	o.rule(strings.Join(vars, "|"), "@gt 1", o.actions(id, o.mode, statusBadRequest, "query parameter given more than once"))
	return nil
}

func (o *opEmitter) params() error {
	for _, p := range o.op.Params {
		if p.Skip {
			continue
		}
		if err := o.valueChecks(p, ""); err != nil {
			return err
		}
	}
	return nil
}

// valueChecks emits the checks on the values of one parameter or form field.
func (o *opEmitter) valueChecks(p Param, keyPrefix string) error {
	v := paramVar(p)
	label := paramLabel(p)
	key := keyPrefix + p.In + ":" + p.Name
	rule := p.ValueRule
	if p.Type == TypeArray {
		if p.MaxItems != nil {
			id, err := o.check(key + " | max_items")
			if err != nil {
				return err
			}
			o.rule("&"+v, fmt.Sprintf("@gt %d", *p.MaxItems), o.actions(id, o.mode, statusBadRequest, label+" has too many values"))
		}
		if p.Items == nil {
			return nil
		}
		rule = *p.Items
	}
	if expr, _ := valueRegex(rule); expr != "" {
		id, err := o.check(key + " | value")
		if err != nil {
			return err
		}
		o.rule(v, "!@rx "+expr, o.actions(id, o.mode, statusBadRequest, label+" does not match its type"))
	}
	if rule.Pattern != "" {
		expr, err := convertPattern(rule.Pattern)
		if err != nil {
			o.warnings = append(o.warnings, Warning{At: o.op.Key + " " + p.In + "." + p.Name, Code: WarnPatternNotRE2, Message: fmt.Sprintf("the pattern is not checked: %v", err)})
		} else {
			id, err := o.check(key + " | pattern")
			if err != nil {
				return err
			}
			o.rule(v, "!@rx "+expr, o.actions(id, o.mode, statusBadRequest, label+" does not match its pattern"))
		}
	}
	if rule.Type == TypeInteger && len(rule.Enum) == 0 {
		if rule.Min != nil {
			id, err := o.check(key + " | minimum")
			if err != nil {
				return err
			}
			o.rule(v, fmt.Sprintf("@lt %d", *rule.Min), o.actions(id, o.mode, statusBadRequest, label+" is below its minimum"))
		}
		if rule.Max != nil {
			id, err := o.check(key + " | maximum")
			if err != nil {
				return err
			}
			o.rule(v, fmt.Sprintf("@gt %d", *rule.Max), o.actions(id, o.mode, statusBadRequest, label+" is above its maximum"))
		}
	}
	if rule.Type == TypeString && len(rule.Enum) == 0 {
		if err := o.lengthChecks(p, v, key, label, rule); err != nil {
			return err
		}
	}
	return nil
}

// lengthChecks emits the length checks. maxLength counts characters while
// Coraza's t:length counts bytes, so the byte length is checked first and
// only a value longer in bytes than maxLength has its characters counted.
// RE2 cannot count beyond 1000, so a larger maxLength is checked in bytes
// against four times the limit, the most bytes UTF-8 needs per character.
func (o *opEmitter) lengthChecks(p Param, v, key, label string, rule ValueRule) error {
	if rule.MaxLength != nil {
		n := *rule.MaxLength
		id, err := o.check(key + " | max_length")
		if err != nil {
			return err
		}
		msg := label + " is too long"
		if expr, ok := lengthRegex(0, n); ok {
			o.rule(v, fmt.Sprintf("@gt %d", n), o.chainActions(id, o.mode, statusBadRequest, msg, "length")+",chain")
			o.chained(v, "!@rx "+expr, "t:none,"+o.setViolation())
		} else {
			o.rule(v, fmt.Sprintf("@gt %d", n*4), o.actions(id, o.mode, statusBadRequest, msg, "length"))
			applied := n * 4
			o.warnings = append(o.warnings, Warning{At: o.op.Key + " " + p.In + "." + p.Name, Code: WarnLengthInBytes, Applied: &applied, Message: "maxLength is above 1000, so the length is checked in bytes against four times the limit"})
		}
	}
	if rule.MinLength != nil && *rule.MinLength > 0 {
		m := *rule.MinLength
		expr, ok := minLengthRegex(m)
		if !ok {
			o.warnings = append(o.warnings, Warning{At: o.op.Key + " " + p.In + "." + p.Name, Code: WarnLengthInBytes, Message: "minLength is above 1000 and is not checked"})
			return nil
		}
		id, err := o.check(key + " | min_length")
		if err != nil {
			return err
		}
		o.rule(v, "!@rx "+expr, o.actions(id, o.mode, statusBadRequest, label+" is too short"))
	}
	return nil
}

func contentTypeRegex(types []string) (string, bool) {
	var alts []string
	for _, ct := range types {
		mt := strings.ToLower(strings.TrimSpace(ct))
		if i := strings.IndexByte(mt, ';'); i >= 0 {
			mt = strings.TrimSpace(mt[:i])
		}
		switch {
		case mt == "*/*" || mt == "*" || mt == "":
			return "", false
		case strings.HasSuffix(mt, "/*"):
			alts = append(alts, literalRegex(strings.TrimSuffix(mt, "*"))+`[^;\s]+`)
		default:
			alts = append(alts, literalRegex(mt))
		}
	}
	if len(alts) == 0 {
		return "", false
	}
	return rxStart + "(?:" + strings.Join(alts, "|") + `)(?:\s*;.*)?` + rxEnd, true
}

func (o *opEmitter) undeclaredBody() error {
	if o.ir.Policy.UndeclaredBody == ActionPass {
		return nil
	}
	id, err := o.check("undeclared_body")
	if err != nil {
		return err
	}
	mode := o.mode
	if o.ir.Policy.UndeclaredBody == ActionLog {
		mode = ModeDetect
	}
	o.rule("REQUEST_HEADERS:Content-Length|&REQUEST_HEADERS:Transfer-Encoding", "!@eq 0", o.actions(id, mode, statusBadRequest, "undeclared request body"))
	return nil
}

func (o *opEmitter) body() error {
	b := o.op.Body
	if b == nil {
		return o.undeclaredBody()
	}
	if b.Required {
		id, err := o.check("body | required")
		if err != nil {
			return err
		}
		// The check rejects only when the request surely has no body:
		// Content-Length is 0, or it is absent on HTTP/1. HTTP/2 and
		// HTTP/3 may carry a body without Content-Length, and the WAF does
		// not see bodies of types it cannot parse.
		o.rule("&REQUEST_HEADERS:Transfer-Encoding", "@eq 0", o.chainActions(id, o.mode, statusBadRequest, "request body is required")+",chain")
		o.chained("REQUEST_HEADERS:Content-Length|&REQUEST_HEADERS:Content-Length", "@eq 0", "t:none,chain")
		o.chained("&REQUEST_HEADERS:Content-Length|REQUEST_PROTOCOL", `@rx \A(?:1|HTTP/1\.[01])\z`, "t:none,"+o.setViolation())
	}
	if b.RequireContentLength {
		id, err := o.check("body | require_content_length")
		if err != nil {
			return err
		}
		o.rule("&REQUEST_HEADERS:Content-Length", "@eq 0", o.chainActions(id, o.mode, statusLengthRequired, "request body without a content length")+",chain")
		o.chained("&REQUEST_HEADERS:Transfer-Encoding", "!@eq 0", "t:none,"+o.setViolation())
	}
	if expr, ok := contentTypeRegex(b.ContentTypes); ok {
		id, err := o.check("body | content_type")
		if err != nil {
			return err
		}
		o.rule("REQUEST_HEADERS:Content-Type", "!@rx "+expr, o.actions(id, o.mode, statusUnsupportedMedia, "unsupported content type", "lowercase"))
		// Without Content-Type the WAF does not parse the body, so none of
		// the checks below would see it.
		if id, err = o.check("body | content_type_missing"); err != nil {
			return err
		}
		const msg = "request body without a content type"
		if b.Required {
			o.rule("&REQUEST_HEADERS:Content-Type", "@eq 0", o.actions(id, o.mode, statusUnsupportedMedia, msg))
		} else {
			o.rule("&REQUEST_HEADERS:Content-Type", "@eq 0", o.chainActions(id, o.mode, statusUnsupportedMedia, msg)+",chain")
			o.chained("REQUEST_HEADERS:Content-Length|&REQUEST_HEADERS:Transfer-Encoding", "!@eq 0", "t:none,"+o.setViolation())
		}
	}
	if b.MaxBytes > 0 {
		id, err := o.check("body | size")
		if err != nil {
			return err
		}
		sizes := "REQUEST_HEADERS:Content-Length|REQUEST_BODY_LENGTH"
		if hasMediaClass(b.ContentTypes, mediaMultipart) {
			sizes += "|FILES_COMBINED_SIZE"
		}
		o.rule(sizes, fmt.Sprintf("@gt %d", b.MaxBytes), o.actions(id, o.mode, statusTooLarge, "request body is too large"))
		if hasMediaClass(b.ContentTypes, mediaJSON) {
			// Under the JSON body processor, Coraza 3.8.1 (tukuyomi 1.7.0
			// Gateways) leaves REQUEST_BODY_LENGTH at 0, and a chunked body
			// has no Content-Length.
			id, err := o.check("body | size_json")
			if err != nil {
				return err
			}
			o.rule("TX:json_request_body", fmt.Sprintf("@gt %d", b.MaxBytes), o.actions(id, o.mode, statusTooLarge, "request body is too large", "length"))
		}
	}
	if hasMediaClass(b.ContentTypes, mediaJSON) {
		// A JSON body that the WAF could not parse, including one cut at
		// the inspection limit, cannot be checked against its schema or
		// its size, so it is rejected.
		id, err := o.check("body | parse_error")
		if err != nil {
			return err
		}
		o.rule("REQBODY_ERROR", "!@eq 0", o.actions(id, o.mode, statusBadRequest, "request body could not be parsed"))
	}
	if b.SchemaFile != "" {
		id, err := o.check("body | schema")
		if err != nil {
			return err
		}
		o.rule("TX:json_request_body", "@validateSchema "+o.assetDir+"/"+b.SchemaFile, o.actions(id, o.mode, statusBadRequest, "request body does not match its schema"))
	}
	return o.formChecks()
}

func hasMediaClass(types []string, class int) bool {
	for _, ct := range types {
		if mediaClass(ct) == class {
			return true
		}
	}
	return false
}

// formChecks checks the fields of a urlencoded body. The checks run only
// when the request is urlencoded, so an operation that also accepts JSON is
// not held to the form's required fields.
func (o *opEmitter) formChecks() error {
	b := o.op.Body
	if len(b.FormFields) == 0 && !b.FormClosed {
		return nil
	}
	skipNonForm, err := o.check("form | skip_other_type")
	if err != nil {
		return err
	}
	skipNoType, err := o.check("form | skip_no_type")
	if err != nil {
		return err
	}
	formEnd := fmt.Sprintf("TKY_OAS_F%d_END", skipNonForm)
	o.rule("REQUEST_HEADERS:Content-Type", "!@rx "+rxStart+`application/x-www-form-urlencoded(?:\s*;.*)?`+rxEnd,
		fmt.Sprintf("id:%d,phase:2,t:none,t:lowercase,pass,nolog,skipAfter:%s", skipNonForm, formEnd))
	o.rule("&REQUEST_HEADERS:Content-Type", "@eq 0",
		fmt.Sprintf("id:%d,phase:2,t:none,pass,nolog,skipAfter:%s", skipNoType, formEnd))

	var required []string
	var names []string
	for _, f := range b.FormFields {
		names = append(names, f.Name)
		if f.Required && !f.Skip {
			required = append(required, "&"+paramVar(f))
		}
	}
	if len(required) > 0 {
		id, err := o.check("form | required")
		if err != nil {
			return err
		}
		// With body inspection off, or on a route that skips it, the WAF
		// sees no fields at all; only a form that it read can miss one.
		o.rule("REQUEST_BODY_LENGTH", "!@eq 0", o.chainActions(id, o.mode, statusBadRequest, "missing required form field")+",chain")
		o.chained(strings.Join(required, "|"), "@eq 0", "t:none,"+o.setViolation())
	}
	if b.FormClosed && o.ir.Policy.UnknownQueryParam != ActionPass {
		id, err := o.check("form | unknown")
		if err != nil {
			return err
		}
		mode := o.mode
		if o.ir.Policy.UnknownQueryParam == ActionLog {
			mode = ModeDetect
		}
		acts := o.actions(id, mode, statusBadRequest, "unknown form field")
		if len(names) == 0 {
			o.rule("ARGS_POST_NAMES", "@unconditionalMatch", acts)
		} else {
			o.rule("ARGS_POST_NAMES", "!@rx "+alternation(names), acts)
		}
	}
	for _, f := range b.FormFields {
		if f.Skip {
			continue
		}
		if err := o.valueChecks(f, "form "); err != nil {
			return err
		}
	}
	o.marker(formEnd)
	return nil
}

// closedParam reports whether every value of the parameter is proven, by the
// checks above, to use only a closed set of characters.
func closedParam(p Param) bool {
	if p.Skip {
		return false
	}
	rule := p.ValueRule
	if p.Type == TypeArray {
		if p.Items == nil {
			return false
		}
		rule = *p.Items
	}
	_, closed := valueRegex(rule)
	return closed
}

// crsExclusion removes closed-type parameters from the CRS rules that carry
// the configured tags. ARGS:name covers the query, the path and form fields
// of that name, so the exclusion is emitted only when no other value can
// arrive under the name unchecked: unknown query parameters must be
// checked, the operation must not accept form or multipart bodies, and
// every parameter of that name must be closed. The rule runs only when no
// check failed, which matters in detect mode, where failed checks pass.
func (o *opEmitter) crsExclusion() error {
	tags := o.ir.Policy.CRSExclusionTags
	if len(tags) == 0 || !o.unknownQueryChecked() {
		return nil
	}
	if b := o.op.Body; b != nil {
		for _, ct := range b.ContentTypes {
			if c := mediaClass(ct); c == mediaForm || c == mediaMultipart || c == mediaOther {
				return nil
			}
		}
	}
	open := map[string]bool{}
	closed := map[string]string{}
	for _, p := range o.op.Params {
		if p.In != InPath && p.In != InQuery {
			continue
		}
		key := p.Name
		if p.In == InPath && p.Key != "" {
			key = p.Key
		}
		if !closedParam(p) {
			open[key] = true
			continue
		}
		closed[key] = key
	}
	var names []string
	for name := range closed {
		if !open[name] {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	id, err := o.alloc.gateID("op "+o.op.Key+" | crs_exclusion", o.id)
	if err != nil {
		return err
	}
	parts := []string{fmt.Sprintf("id:%d", id), "phase:2", "t:none", "pass", "nolog"}
	for _, name := range names {
		for _, tag := range tags {
			parts = append(parts, fmt.Sprintf("ctl:ruleRemoveTargetByTag=%s;ARGS:%s", tag, name))
		}
	}
	// A urlencoded or multipart body can carry a field of the same name
	// even when the operation declares no body; such a request keeps the
	// CRS checks.
	guard, err := o.check("crs_exclusion_guard")
	if err != nil {
		return err
	}
	o.comment("values proven to be of a closed type are left out of the CRS checks")
	// Coraza matches the key of ARGS:name without regard to case, so the
	// guard ignores case too. Coraza lower-cases keys with Unicode rules, so
	// ARGS:id also removes a field named "\u0130d" and ARGS:kid one named
	// "\u212aid" (KELVIN SIGN). (?i) does not match them: Go does not fold
	// U+0130, and Coraza 3.8.2 folds ASCII letters only. A field name that is
	// not ASCII therefore keeps the CRS checks.
	o.rule("ARGS_POST_NAMES", "@rx (?i)"+alternation(names)+`|[^\x{0}-\x{7f}]`, fmt.Sprintf("id:%d,phase:2,t:none,pass,nolog,setvar:'%s=1'", guard, o.violation))
	o.rule("&TX:"+strings.TrimPrefix(o.violation, "tx."), "@eq 0", strings.Join(parts, ","))
	return nil
}

// restpathLiteral escapes fixed path text for the @rx path rule and for the
// @restpath argument of Coraza 3.8.1, which turns "/" into "\/" and {name}
// into a group and reads everything else as a regular expression.
func restpathLiteral(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0x80:
			b.WriteByte(c)
		case strings.IndexByte(`\.+*?()|[]{}^$`, c) >= 0:
			if c == '{' || c == '}' {
				return "", fmt.Errorf("unexpected %q in %q", string(c), s)
			}
			b.WriteByte('\\')
			b.WriteByte(c)
		case isPathLiteralByte(c):
			b.WriteByte(c)
		default:
			return "", fmt.Errorf("the character %q in %q is not supported", string(c), s)
		}
	}
	return b.String(), nil
}

// restpathPlaceholder matches a {name} placeholder in a @restpath argument.
// Fixed text cannot hold braces: restpathLiteral refuses them.
var restpathPlaceholder = regexp.MustCompile(`\{([^}]+)\}`)

func hasPathParam(parts []pathPart) bool {
	for _, part := range parts {
		if part.param != "" {
			return true
		}
	}
	return false
}

// restpathLiteralTemplate builds the @restpath argument for Coraza 3.8.2,
// which quotes the text outside the placeholders itself. The fixed text has
// passed restpathLiteral already.
func restpathLiteralTemplate(parts []pathPart, keys map[string]string) string {
	var b strings.Builder
	for _, part := range parts {
		if part.param != "" {
			key := keys[part.param]
			if key == "" {
				key = part.param
			}
			b.WriteString("{" + key + "}")
			continue
		}
		b.WriteString(part.literal)
	}
	return b.String()
}

// compilesOnCoraza381 reports whether Coraza 3.8.1 can compile arg as a
// @restpath argument. That version reads it as an expression, so a fixed
// text such as "(x" would make a tukuyomi 1.7.0 Gateway refuse the whole rule
// file. The conversion is the one of that version.
func compilesOnCoraza381(arg string) error {
	expr := strings.ReplaceAll(arg, "/", `\/`)
	expr = restpathPlaceholder.ReplaceAllString(expr, `(?P<$1>[^?/]+)`)
	_, err := regexp.Compile(expr)
	return err
}

// restpathTemplate builds the @restpath argument of Coraza 3.8.1 for a path
// template, without the \A and \z that the caller adds. With its
// placeholders replaced by [^?/]+ it is the expression of the @rx path rule.
func restpathTemplate(parts []pathPart, keys map[string]string, trailing string) (string, error) {
	var b strings.Builder
	for _, part := range parts {
		if part.param != "" {
			key := keys[part.param]
			if key == "" {
				key = part.param
			}
			b.WriteString("{" + key + "}")
			continue
		}
		lit, err := restpathLiteral(part.literal)
		if err != nil {
			return "", err
		}
		b.WriteString(lit)
	}
	out := b.String()
	if trailing == TrailingSlashIgnore {
		if out != "/" {
			out = strings.TrimSuffix(out, "/") + "/?"
		}
	}
	return out, nil
}
