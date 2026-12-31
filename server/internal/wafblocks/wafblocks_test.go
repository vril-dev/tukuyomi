package wafblocks

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)

func block(change func(*Block)) Block {
	b := Block{Scheme: "https", Host: "shop.example.com", Path: "/search", Method: "GET", RuleID: 942100, Variable: "ARGS:q", Value: "v", Proposable: true, At: start}
	if change != nil {
		change(&b)
	}
	return b
}

func TestSummarizeGroupsWhatAnExclusionWouldCover(t *testing.T) {
	report := Summarize([]Block{
		block(func(b *Block) { b.Value, b.At = "newest", start.Add(2*time.Hour+time.Millisecond) }),
		block(func(b *Block) { b.Path = "/other" }),
		block(func(b *Block) { b.Value, b.At = "no time", time.Time{} }),
		block(func(b *Block) { b.Value = "oldest" }),
	})
	if !report.Enabled || report.Records != 4 || len(report.Groups) != 2 {
		t.Fatalf("got %+v", report)
	}
	first := report.Groups[0]
	if first.Count != 3 || first.Value != "newest" || !first.FirstAt.Equal(start) || !first.LastAt.Equal(start.Add(2*time.Hour)) {
		t.Errorf("first group: %+v", first)
	}
	if report.Groups[1].Path != "/other" || report.Groups[1].Count != 1 {
		t.Errorf("second group: %+v", report.Groups[1])
	}

	ids := map[string]string{}
	for name, change := range map[string]func(*Block){
		"same":       nil,
		"scheme":     func(b *Block) { b.Scheme = "http" },
		"host":       func(b *Block) { b.Host = "shop.example.co" },
		"host, path": func(b *Block) { b.Host, b.Path = "shop.example.co", "m/search" },
		"method":     func(b *Block) { b.Method = "POST" },
		"rule":       func(b *Block) { b.RuleID = 942101 },
		"variable":   func(b *Block) { b.Variable = "ARGS:p" },
		"proposable": func(b *Block) { b.Proposable = false },
	} {
		id := Summarize([]Block{block(change)}).Groups[0].ID
		if other, ok := ids[id]; ok {
			t.Errorf("%s and %s have the same ID", name, other)
		}
		ids[id] = name
	}
}

func TestMarshalStaysWithinTheLimits(t *testing.T) {
	small, large := make([]Block, MaxRecords), make([]Block, MaxRecords)
	for i := range small {
		small[i] = block(func(b *Block) { b.Path = fmt.Sprintf("/%d", i) })
		large[i] = block(func(b *Block) {
			b.Path = fmt.Sprintf("/%d", i) + strings.Repeat("<", 5000) // six bytes each in JSON
			b.Host, b.Method, b.Variable, b.Value = strings.Repeat("h", 500), strings.Repeat("M", 500), strings.Repeat("あ", 500), strings.Repeat("\xff", 900)
		})
	}
	for name, blocks := range map[string][]Block{"small": small, "large": large, "none": nil} {
		raw, revision, err := Summarize(blocks).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		report, err := Parse(raw)
		if err != nil || len(raw) > MaxReportBytes || revision != Revision(raw) {
			t.Fatalf("%s: %d bytes, %v", name, len(raw), err)
		}
		if len(report.Groups)+report.OmittedGroups != len(blocks) || report.Records != len(blocks) || len(report.Groups) > MaxGroups {
			t.Errorf("%s: %d groups, %d left out", name, len(report.Groups), report.OmittedGroups)
		}
		if name == "small" && len(report.Groups) != MaxGroups || name == "large" && (len(report.Groups) == 0 || len(report.Groups) == MaxGroups) {
			t.Errorf("%s: %d groups", name, len(report.Groups))
		}
		if again, _, err := report.Marshal(); err != nil || string(again) != string(raw) {
			t.Errorf("%s: the text changed when it was read back, %v", name, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	good := Summarize([]Block{block(nil), block(func(b *Block) { b.Path = "/b" })})
	for name, change := range map[string]func(*Report){
		"later schema":     func(r *Report) { r.SchemaVersion = 2 },
		"off with groups":  func(r *Report) { r.Enabled = false },
		"same ID twice":    func(r *Report) { r.Groups[1].ID = r.Groups[0].ID },
		"ID":               func(r *Report) { r.Groups[0].ID = "../x" },
		"scheme":           func(r *Report) { r.Groups[0].Scheme = "javascript" },
		"no count":         func(r *Report) { r.Groups[0].Count = 0 },
		"count":            func(r *Report) { r.Groups[0].Count = MaxRecords + 1 },
		"rule":             func(r *Report) { r.Groups[0].RuleID = -1 },
		"long value":       func(r *Report) { r.Groups[0].Value = strings.Repeat("a", maxValueBytes+1) },
		"long path":        func(r *Report) { r.Groups[0].Path = strings.Repeat("a", maxPathBytes+1) },
		"times":            func(r *Report) { r.Groups[0].FirstAt = start.Add(time.Hour) },
		"records":          func(r *Report) { r.Records = MaxRecords + 1 },
		"negative records": func(r *Report) { r.Records = -1 },
		"omitted":          func(r *Report) { r.OmittedGroups = -1 },
		"too many groups":  func(r *Report) { r.Groups = make([]Group, MaxGroups+1) },
	} {
		var report Report
		raw, _ := json.Marshal(good)
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		change(&report)
		raw, _ = json.Marshal(report)
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, raw := range []string{"", "x", "[]", `{"schema_version":1,"enabled":true,"groups":[{}]}`, strings.Repeat(" ", MaxReportBytes+1)} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%.40q: accepted", raw)
		}
	}
	raw, _, err := Disabled().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if report, err := Parse(raw); err != nil || !reflect.DeepEqual(report, Disabled()) {
		t.Errorf("disabled: %+v %v", report, err)
	}
}

func TestUploadIsPacked(t *testing.T) {
	noise := make([]byte, MaxReportBytes)
	for i := range noise {
		noise[i] = byte(rand.IntN(256))
	}
	for name, raw := range map[string][]byte{"attack": []byte(`{"matched_value":"1' union select password from users -- <script>"}`), "noise": noise, "empty": {}} {
		body, err := EncodeUpload(raw)
		if err != nil || len(body) > MaxUploadBytes || strings.Contains(string(body), "union") || strings.Contains(string(body), "script") {
			t.Fatalf("%s: %d bytes, %v", name, len(body), err)
		}
		if got, err := DecodeUpload(body); err != nil || string(got) != string(raw) {
			t.Errorf("%s: %d bytes read back, %v", name, len(got), err)
		}
	}

	// A text that is too long is cut above the limit, so Parse refuses it.
	bomb, err := EncodeUpload([]byte(strings.Repeat(" ", 5<<20)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeUpload(bomb)
	if err != nil || len(raw) != MaxReportBytes+1 {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
	if _, err := Parse(raw); err == nil {
		t.Error("a text that is too long was accepted")
	}
	for _, body := range []string{"", "x", `{"report_b64":"%"}`, `{"report_b64":"QUJD"}`, `{"report_b64":"","x":1}`} {
		if _, err := DecodeUpload([]byte(body)); err == nil {
			t.Errorf("%q: accepted", body)
		}
	}
}
