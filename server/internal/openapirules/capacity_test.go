package openapirules

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func bigSpec(paths int) string {
	var b strings.Builder
	b.WriteString("openapi: 3.0.3\ninfo: {title: big, version: '1'}\nservers: [{url: /api}]\npaths:\n")
	for i := 0; i < paths; i++ {
		fmt.Fprintf(&b, "  /r%d/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, required: true, schema: {type: integer, minimum: 1, maximum: 1000}}\n        - {name: q, in: query, schema: {type: string, maxLength: 20}}\n        - {name: n, in: query, required: true, schema: {type: integer, minimum: 0, maximum: 9}}\n        - {name: e, in: query, schema: {type: string, enum: [a, b]}}\n      responses: {'200': {description: ok}}\n    post:\n      requestBody: {required: true, content: {application/json: {schema: {type: object, properties: {a: {type: string, maxLength: 5}}}}}}\n      responses: {'200': {description: ok}}\n", i)
	}
	return b.String()
}

// TestLargeDescriptionUsesTheWholeIDRange checks that a description far
// beyond the 89 path blocks still fits, because IDs that the blocks leave
// unused are taken once the overflow range is full.
func TestLargeDescriptionUsesTheWholeIDRange(t *testing.T) {
	out, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: []byte(bigSpec(300))}}, Options: Options{AssetDir: "x"}})
	if err != nil {
		t.Fatalf("600 operations: %v", err)
	}
	if !hasWarning(out.Warnings, WarnRuleIDOverflow) || out.RuleCount < 7000 {
		t.Fatalf("rules = %d", out.RuleCount)
	}
	if _, err := Generate(Input{Files: []File{{Path: "a.yaml", Data: []byte(bigSpec(400))}}, Options: Options{AssetDir: "x"}}); !errors.Is(err, ErrRuleIDsExhausted) {
		t.Fatalf("800 operations: err = %v, want ErrRuleIDsExhausted", err)
	}
}
