// Package wafblocks holds what a Gateway and Center exchange about WAF blocks: the report of
// the recent blocks, and the tasks of FP Tuner that an operator starts from it. The
// Gateway masks what goes into the report. The package limits the size and checks what was
// received. It has no access to the DB.
package wafblocks

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SchemaVersion is raised with a change that an older Center must not ignore.
	SchemaVersion = 1
	// MaxRecords is the number of blocks that a Gateway looks at.
	MaxRecords = 1000
	// MaxGroups limits the groups of a report.
	MaxGroups = 100
	// MaxReportBytes limits the text of a report.
	MaxReportBytes = 256 * 1024
	// MaxUploadBytes is enough for a text that cannot be compressed, in base64.
	MaxUploadBytes = 360 * 1024

	maxHostBytes     = 255
	maxPathBytes     = 2048
	maxMethodBytes   = 32
	maxVariableBytes = 255
	maxValueBytes    = 512
)

var groupIDAllowed = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Block is one block, masked. Blocks that are the same except for At, Value and
// ValueWithheld become one group.
type Block struct {
	Scheme   string `json:"scheme,omitempty"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	Method   string `json:"method"`
	RuleID   int    `json:"rule_id"`
	Variable string `json:"matched_variable,omitempty"`
	Value    string `json:"matched_value,omitempty"`
	// ValueWithheld is true when the name of the variable stands for a credential.
	ValueWithheld bool `json:"value_withheld,omitempty"`
	// Proposable is false for a block that no exclusion can stand for, such as one by a
	// limit of the request body.
	Proposable bool      `json:"proposable"`
	At         time.Time `json:"-"`
}

// Group holds the newest of its blocks.
type Group struct {
	// ID is a hash of what the blocks have in common. The Gateway finds the group again
	// by it.
	ID string `json:"id"`
	Block
	Count   int       `json:"count"`
	FirstAt time.Time `json:"first_at,omitzero"`
	LastAt  time.Time `json:"last_at,omitzero"`
}

type Report struct {
	SchemaVersion int `json:"schema_version"`
	// Enabled is false when the Gateway sends no blocks. The report is then empty, and
	// Center forgets those that it had.
	Enabled bool `json:"enabled"`
	// Records is the number of blocks that were looked at.
	Records int     `json:"records"`
	Groups  []Group `json:"groups"`
	// OmittedGroups is the number of older groups that did not fit.
	OmittedGroups int `json:"omitted_groups,omitempty"`
}

// Disabled is the report of a Gateway that sends no blocks.
func Disabled() Report {
	return Report{SchemaVersion: SchemaVersion, Groups: []Group{}}
}

// Summarize groups the blocks. The newest block comes first, and so does its group.
func Summarize(blocks []Block) Report {
	report := Report{SchemaVersion: SchemaVersion, Enabled: true, Records: len(blocks), Groups: []Group{}}
	index := map[string]int{}
	for _, block := range blocks {
		block = block.clamp()
		id := block.GroupID()
		at := block.At.UTC().Truncate(time.Second)
		if block.At.IsZero() {
			at = time.Time{}
		}
		i, ok := index[id]
		if !ok {
			index[id] = len(report.Groups)
			report.Groups = append(report.Groups, Group{ID: id, Block: block, Count: 1, FirstAt: at, LastAt: at})
			continue
		}
		group := &report.Groups[i]
		group.Count++
		if !at.IsZero() {
			if group.FirstAt.IsZero() || at.Before(group.FirstAt) {
				group.FirstAt = at
			}
			if at.After(group.LastAt) {
				group.LastAt = at
			}
		}
	}
	return report
}

func (b Block) clamp() Block {
	b.Host = clamp(b.Host, maxHostBytes)
	b.Path = clamp(b.Path, maxPathBytes)
	b.Method = clamp(b.Method, maxMethodBytes)
	b.Variable = clamp(b.Variable, maxVariableBytes)
	b.Value = clamp(b.Value, maxValueBytes)
	b.RuleID = max(b.RuleID, 0)
	return b
}

// clamp cuts on a character boundary. Text that is not UTF-8 would become longer in JSON.
func clamp(text string, limit int) string {
	text = strings.ToValidUTF8(text, "?")
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

// GroupID is the ID of the group that the block belongs to.
func (b Block) GroupID() string {
	b = b.clamp()
	h := sha256.New()
	for _, part := range []string{b.Scheme, b.Host, b.Path, b.Method, strconv.Itoa(b.RuleID), b.Variable, strconv.FormatBool(b.Proposable)} {
		// The length keeps "a" and "bc" apart from "ab" and "c".
		_, _ = fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Marshal returns the text of the report and its revision, a hash of the text. It leaves
// out the last groups when there are too many or the text is too long.
func (r Report) Marshal() (raw []byte, revision string, err error) {
	keep, size := 0, 1024 // more than the text around the groups
	for ; keep < len(r.Groups) && keep < MaxGroups; keep++ {
		group, err := json.Marshal(r.Groups[keep])
		if err != nil {
			return nil, "", err
		}
		if size += len(group) + 1; size > MaxReportBytes {
			break
		}
	}
	r.OmittedGroups += len(r.Groups) - keep
	r.Groups = append([]Group{}, r.Groups[:keep]...)
	if err := r.validate(); err != nil {
		return nil, "", err
	}
	if raw, err = json.Marshal(r); err != nil {
		return nil, "", err
	}
	return raw, Revision(raw), nil
}

// Revision is the revision of a report as it was sent.
func Revision(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type upload struct {
	GzipB64 string `json:"gzip_b64"`
}

// EncodeUpload packs the text of a report or a result for the way to Center. A Gateway in
// front of Center would take the values in it, which come from attacks, for an attack.
func EncodeUpload(raw []byte) ([]byte, error) {
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	if _, err := writer.Write(raw); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return json.Marshal(upload{GzipB64: base64.StdEncoding.EncodeToString(packed.Bytes())})
}

// DecodeUpload returns the text. Parse or ParseResult checks it.
func DecodeUpload(body []byte) ([]byte, error) {
	var in upload
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return nil, errors.New("the upload cannot be read")
	}
	packed, err := base64.StdEncoding.DecodeString(in.GzipB64)
	if err != nil {
		return nil, errors.New("the upload cannot be read")
	}
	reader, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, errors.New("the upload cannot be read")
	}
	// A small upload can hold a text of any length. Parse refuses one that is too long.
	raw, err := io.ReadAll(io.LimitReader(reader, MaxReportBytes+1))
	if err != nil {
		return nil, errors.New("the upload cannot be read")
	}
	return raw, nil
}

// Parse reads and checks the text of a report that was received.
func Parse(raw []byte) (Report, error) {
	if len(raw) > MaxReportBytes {
		return Report{}, fmt.Errorf("the report exceeds %d KiB", MaxReportBytes>>10)
	}
	var report Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return Report{}, errors.New("the report cannot be read")
	}
	if err := report.validate(); err != nil {
		return Report{}, err
	}
	if report.Groups == nil {
		report.Groups = []Group{}
	}
	return report, nil
}

func (r Report) validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version %d is not known", r.SchemaVersion)
	}
	if !r.Enabled && (len(r.Groups) > 0 || r.Records != 0 || r.OmittedGroups != 0) {
		return errors.New("a report that is not enabled must be empty")
	}
	if len(r.Groups) > MaxGroups || r.Records < 0 || r.Records > MaxRecords || r.OmittedGroups < 0 || r.OmittedGroups > MaxRecords {
		return errors.New("the report holds too many blocks")
	}
	ids := make(map[string]struct{}, len(r.Groups))
	for i, group := range r.Groups {
		if _, ok := ids[group.ID]; ok || !groupIDAllowed.MatchString(group.ID) {
			return fmt.Errorf("group %d: the ID is not valid or used twice", i)
		}
		ids[group.ID] = struct{}{}
		if group.Block.clamp() != group.Block || group.Count < 1 || group.Count > MaxRecords ||
			!slices.Contains([]string{"", "http", "https"}, group.Scheme) || group.FirstAt.After(group.LastAt) {
			return fmt.Errorf("group %d is not valid", i)
		}
	}
	return nil
}
