// Package openapirules turns an OpenAPI description into allow-list WAF rules.
//
// The conversion runs in four deterministic stages:
//
//  1. Load: read YAML or JSON, convert Swagger 2.0 to OpenAPI 3, and resolve
//     external $ref values only against the files that were supplied with the
//     description. URLs are never fetched.
//  2. Normalize: expand $ref values, join servers or basePath onto the paths,
//     and merge path-level and operation-level parameters.
//  3. IR: keep only the constraints the rules need, as a small YAML document,
//     and layer the operator's overrides on top of it.
//  4. Emit: write a SecLang rule file, one JSON Schema per request body, and a
//     lock file that keeps rule IDs stable across regenerations.
//
// The same input and the same lock file always produce byte-identical output.
package openapirules

// GeneratorVersion names the output format. It is written into every
// generated file and changes only when the generated rules change shape.
const GeneratorVersion = "tukuyomi-openapi-rules/3"

// IRVersion is the version of the intermediate representation format.
const IRVersion = 1

// Rule modes.
const (
	ModeDetect  = "detect"
	ModeEnforce = "enforce"
)

// Operation modes. Inherit takes the mode of the whole rule set.
const (
	OperationModeInherit = "inherit"
)

// Actions for requests that the description does not cover.
const (
	ActionDeny = "deny"
	ActionLog  = "log"
	ActionPass = "pass"
)

// Trailing slash handling for path matching.
const (
	TrailingSlashStrict = "strict"
	TrailingSlashIgnore = "ignore"
)

// Parameter locations.
const (
	InPath   = "path"
	InQuery  = "query"
	InHeader = "header"
	InCookie = "cookie"
	InForm   = "form"
)

// Parameter types kept in the IR.
const (
	TypeString  = "string"
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeBoolean = "boolean"
	TypeArray   = "array"
)

// IR is the intermediate representation. People review and diff this
// document; the rule file and the body schemas are derived from it.
type IR struct {
	IRVersion   int         `yaml:"ir_version"`
	Source      Source      `yaml:"source"`
	Policy      Policy      `yaml:"policy"`
	ScopePrefix string      `yaml:"scope_prefix"`
	Operations  []Operation `yaml:"operations"`
	Warnings    []Warning   `yaml:"warnings,omitempty"`
}

// Source identifies the description the IR was built from.
type Source struct {
	Format  string `yaml:"format"`
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
	SHA256  string `yaml:"sha256"`
}

// Policy holds the settings that apply to the whole rule set.
type Policy struct {
	// Mode is detect (log only) or enforce (reject).
	Mode string `yaml:"mode"`
	// UnknownEndpoint applies to paths under ScopePrefix that match no path
	// in the description: deny (404), log, or pass.
	UnknownEndpoint string `yaml:"unknown_endpoint"`
	// UnknownMethod applies when a path matches but the method does not:
	// deny (405), log, or pass.
	UnknownMethod string `yaml:"unknown_method"`
	// UnknownQueryParam applies to query parameters that the operation does
	// not declare: deny (400), log, or pass.
	UnknownQueryParam string `yaml:"unknown_query_param"`
	// UndeclaredBody applies to operations without a requestBody.
	UndeclaredBody string `yaml:"undeclared_body"`
	// DefaultMaxLength is applied to strings that have no maxLength.
	DefaultMaxLength int `yaml:"default_max_length"`
	// DefaultMaxBodyBytes is applied to request bodies. OpenAPI has no
	// field for a body size limit.
	DefaultMaxBodyBytes int `yaml:"default_max_body_bytes"`
	// TrailingSlash is strict (the path must match exactly) or ignore (one
	// trailing slash is accepted).
	TrailingSlash string `yaml:"trailing_slash"`
	// AllowHeadForGet accepts HEAD wherever GET is declared and HEAD is not.
	AllowHeadForGet bool `yaml:"allow_head_for_get"`
	// RuleIDBase is the first rule ID. The rule set uses RuleIDBase to
	// RuleIDBase+9999.
	RuleIDBase int `yaml:"rule_id_base"`
	// CRSExclusionTags are the rule tags whose rules stop inspecting a
	// parameter once its value is proven to match a closed type.
	CRSExclusionTags []string `yaml:"crs_exclusion_tags"`
}

// Operation is one method on one path.
type Operation struct {
	// Key is "METHOD /path" with the path as written in the description.
	// The lock file and the overrides refer to operations by this key.
	Key         string `yaml:"key"`
	OperationID string `yaml:"operation_id,omitempty"`
	Method      string `yaml:"method"`
	// Path is the path template as written in the description, without the
	// scope prefix.
	Path string `yaml:"path"`
	// Specificity is the number of fixed path segments. Paths with more
	// fixed segments are matched first.
	Specificity int `yaml:"specificity"`
	// Enforce overrides Policy.Mode for this operation: inherit, detect or
	// enforce.
	Enforce  string        `yaml:"enforce"`
	Params   []Param       `yaml:"params,omitempty"`
	Body     *Body         `yaml:"body"`
	Security []Alternative `yaml:"security,omitempty"`
	// QueryOpen disables the unknown query parameter check, for operations
	// whose parameter names cannot be listed (for example deepObject).
	QueryOpen bool `yaml:"query_open,omitempty"`
}

// Alternative is one way to authenticate: every credential in it must be
// present. An operation is satisfied by any one alternative.
type Alternative struct {
	Credentials []Credential `yaml:"credentials"`
}

// Credential is where a credential is expected. Only its presence is
// checked; the application validates the value.
type Credential struct {
	Scheme string `yaml:"scheme"`
	In     string `yaml:"in"`
	Name   string `yaml:"name"`
}

// ValueRule holds the constraints on one value.
type ValueRule struct {
	Type      string   `yaml:"type"`
	Format    string   `yaml:"format,omitempty"`
	Enum      []string `yaml:"enum,omitempty"`
	Pattern   string   `yaml:"pattern,omitempty"`
	MinLength *int     `yaml:"min_length,omitempty"`
	MaxLength *int     `yaml:"max_length,omitempty"`
	// Min and Max are inclusive integer bounds. Exclusive bounds in the
	// description are converted to inclusive ones.
	Min *int64 `yaml:"min,omitempty"`
	Max *int64 `yaml:"max,omitempty"`
}

// Param is one parameter of an operation.
type Param struct {
	In       string `yaml:"in"`
	Name     string `yaml:"name"`
	Required bool   `yaml:"required"`
	// Key is the name used inside the rule. It differs from Name only for
	// path parameters whose name is not a valid regular expression group
	// name.
	Key       string `yaml:"key,omitempty"`
	ValueRule `yaml:",inline"`
	Items     *ValueRule `yaml:"items,omitempty"`
	MaxItems  *int       `yaml:"max_items,omitempty"`
	// Skip keeps the parameter as a known name but emits no checks for it.
	Skip bool `yaml:"skip,omitempty"`
}

// Body is the request body of an operation.
type Body struct {
	Required             bool     `yaml:"required"`
	ContentTypes         []string `yaml:"content_types"`
	MaxBytes             int      `yaml:"max_bytes"`
	RequireContentLength bool     `yaml:"require_content_length"`
	// SchemaFile is the JSON Schema for JSON bodies, relative to the
	// generated asset directory.
	SchemaFile string `yaml:"schema_file,omitempty"`
	// FormFields are the fields of an application/x-www-form-urlencoded
	// body.
	FormFields []Param `yaml:"form_fields,omitempty"`
	// FormClosed rejects form fields that FormFields does not list.
	FormClosed bool `yaml:"form_closed,omitempty"`
}

// Warning reports a place where the description is too loose or cannot be
// expressed as a rule.
type Warning struct {
	At      string `yaml:"at" json:"at"`
	Code    string `yaml:"code" json:"code"`
	Applied *int   `yaml:"applied,omitempty" json:"applied,omitempty"`
	Message string `yaml:"message" json:"message"`
}

// Warning codes.
const (
	WarnSpecInvalid            = "SPEC_INVALID"
	WarnNoMaxLength            = "NO_MAX_LENGTH"
	WarnNoMaxBodyBytes         = "NO_MAX_BODY_BYTES"
	WarnLengthInBytes          = "LENGTH_IN_BYTES"
	WarnPatternNotRE2          = "PATTERN_NOT_RE2"
	WarnUnknownFormat          = "UNKNOWN_FORMAT"
	WarnUntypedParam           = "UNTYPED_PARAM"
	WarnOpenObject             = "OPEN_OBJECT"
	WarnNumberRangeNotEnforced = "NUMBER_RANGE_NOT_ENFORCED"
	WarnUnsupportedStyle       = "UNSUPPORTED_PARAM_STYLE"
	WarnUnsupportedName        = "UNSUPPORTED_PARAM_NAME"
	WarnUnsupportedPath        = "UNSUPPORTED_PATH"
	WarnBodyNotValidated       = "BODY_NOT_VALIDATED"
	WarnBodySizeNotMeasured    = "BODY_SIZE_NOT_MEASURED"
	WarnSecurityNotChecked     = "SECURITY_NOT_CHECKED"
	WarnMultipleServerPaths    = "MULTIPLE_SERVER_PATHS"
	WarnServerVariable         = "SERVER_VARIABLE"
	WarnServersIgnored         = "SERVERS_IGNORED"
	WarnScopeIsRoot            = "SCOPE_IS_ROOT"
	WarnPathParamRenamed       = "PATH_PARAM_RENAMED"
	WarnOverrideUnmatched      = "OVERRIDE_UNMATCHED"
	WarnRuleIDOverflow         = "RULE_ID_OVERFLOW"
	WarnLockReset              = "LOCK_RESET"
)
