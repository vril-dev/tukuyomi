package wafexclusion

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// SchemaVersion is raised with every change that an older version must not ignore,
	// such as another condition of an exclusion.
	SchemaVersion = 1

	// MinID to MaxID are apart from 190000000 to 198999999, the IDs that v1.9.0 writes
	// into a rule file: the WAF does not load two rules with the same ID.
	MinID = 199000001
	MaxID = 199999999

	// MaxExclusions keeps the time that a request spends on them below 1 ms.
	MaxExclusions = 500
)

var revisionAllowed = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	// ErrUnknownSchema is the error of a document that a later version wrote.
	ErrUnknownSchema = errors.New("the exclusions were written by a later version")
	// ErrTooMany is the error of a change that exceeds MaxExclusions.
	ErrTooMany = fmt.Errorf("at most %d exclusions are possible", MaxExclusions)
	// ErrNotFound is the error of a change to an exclusion that is not in the document.
	ErrNotFound = errors.New("the exclusion does not exist")
)

// Document is the list of exclusions as it is stored.
type Document struct {
	SchemaVersion int         `json:"schema_version"`
	NextID        int         `json:"next_id"`
	Exclusions    []Exclusion `json:"exclusions"`
	// CenterRevision is the revision of the last set of Center.
	CenterRevision string `json:"center_revision,omitempty"`
}

func NewDocument() Document {
	return Document{SchemaVersion: SchemaVersion, NextID: MinID, Exclusions: []Exclusion{}}
}

// ParseDocument reads and checks a stored document.
func ParseDocument(raw []byte) (Document, error) {
	var version struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &version); err != nil {
		return Document{}, fmt.Errorf("read the exclusions: %w", err)
	}
	if version.SchemaVersion > SchemaVersion {
		return Document{}, fmt.Errorf("%w (schema_version %d)", ErrUnknownSchema, version.SchemaVersion)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Document{}, fmt.Errorf("read the exclusions: %w", err)
	}
	if err := doc.validate(); err != nil {
		return Document{}, err
	}
	if doc.Exclusions == nil {
		doc.Exclusions = []Exclusion{}
	}
	return doc, nil
}

func (d Document) validate() error {
	if d.SchemaVersion != SchemaVersion {
		return fmt.Errorf("read the exclusions: schema_version %d is not valid", d.SchemaVersion)
	}
	if d.NextID < MinID || d.NextID > MaxID+1 {
		return fmt.Errorf("read the exclusions: next_id %d is not valid", d.NextID)
	}
	if len(d.Exclusions) > MaxExclusions {
		return ErrTooMany
	}
	if d.CenterRevision != "" && !revisionAllowed.MatchString(d.CenterRevision) {
		return errors.New("read the exclusions: center_revision is not valid")
	}
	ids := make(map[int]struct{}, len(d.Exclusions))
	centerIDs := map[int]struct{}{}
	for _, e := range d.Exclusions {
		if e.ID < MinID || e.ID >= d.NextID {
			return fmt.Errorf("exclusion %d: the ID is not valid", e.ID)
		}
		if _, ok := ids[e.ID]; ok {
			return fmt.Errorf("exclusion %d: the ID is used twice", e.ID)
		}
		ids[e.ID] = struct{}{}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("exclusion %d: %w", e.ID, err)
		}
		if e.Origin == OriginCenter {
			if _, ok := centerIDs[e.CenterID]; ok {
				return fmt.Errorf("exclusion %d: the center_id is used twice", e.ID)
			}
			centerIDs[e.CenterID] = struct{}{}
		}
	}
	return nil
}

// Marshal returns the document as it is stored.
func (d Document) Marshal() ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(d)
}

func (d Document) clone() Document {
	d.Exclusions = slices.Clone(d.Exclusions)
	return d
}

// Add returns the document with the exclusion under a new ID. An exclusion of this
// Gateway with the same effect is returned instead of adding it. The new one takes its
// place when it has expired, or when only the new one reaches the rules of phase 1.
func (d Document) Add(e Exclusion, now time.Time) (next Document, added Exclusion, duplicate bool, err error) {
	next = d.clone()
	for i, current := range next.Exclusions {
		if current.Origin != e.Origin || !current.SameEffect(e) {
			continue
		}
		if !current.Expired(now) && (e.LoadedLast || !current.LoadedLast) {
			return d, current, true, nil
		}
		next.Exclusions = slices.Delete(next.Exclusions, i, i+1)
		break
	}
	if added, err = next.append(e); err != nil {
		return d, Exclusion{}, false, err
	}
	return next, added, false, nil
}

// HasSameEffect reports whether the document has an exclusion of the same origin with the
// same effect, expired or not.
func (d Document) HasSameEffect(e Exclusion) bool {
	return slices.ContainsFunc(d.Exclusions, func(current Exclusion) bool {
		return current.Origin == e.Origin && current.SameEffect(e)
	})
}

func (d *Document) append(e Exclusion) (Exclusion, error) {
	if len(d.Exclusions) >= MaxExclusions {
		return Exclusion{}, ErrTooMany
	}
	if d.NextID > MaxID {
		return Exclusion{}, errors.New("no ID is left for another exclusion")
	}
	e.ID = d.NextID
	e.ExpiresAt = wholeSeconds(e.ExpiresAt)
	e.CreatedAt = wholeSeconds(e.CreatedAt)
	if err := e.Validate(); err != nil {
		return Exclusion{}, err
	}
	d.NextID++
	d.Exclusions = append(d.Exclusions, e)
	return e, nil
}

func wholeSeconds(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC().Truncate(time.Second)
}

// Find returns the exclusion with the ID.
func (d Document) Find(id int) (Exclusion, bool) {
	i := slices.IndexFunc(d.Exclusions, func(e Exclusion) bool { return e.ID == id })
	if i < 0 {
		return Exclusion{}, false
	}
	return d.Exclusions[i], true
}

// Remove returns the document without the exclusion.
func (d Document) Remove(id int) (Document, error) {
	i := slices.IndexFunc(d.Exclusions, func(e Exclusion) bool { return e.ID == id })
	if i < 0 {
		return d, ErrNotFound
	}
	next := d.clone()
	next.forgetCenterSet(d.Exclusions[i])
	next.Exclusions = slices.Delete(next.Exclusions, i, i+1)
	return next, nil
}

// forgetCenterSet makes the Gateway ask Center for the set again after one of its
// exclusions was changed here, which is possible while the Gateway is not enrolled.
func (d *Document) forgetCenterSet(changed Exclusion) {
	if changed.Origin == OriginCenter {
		d.CenterRevision = ""
	}
}

// Replace returns the document with a changed exclusion, found by its ID.
func (d Document) Replace(e Exclusion) (Document, error) {
	next := d.clone()
	i := slices.IndexFunc(next.Exclusions, func(current Exclusion) bool { return current.ID == e.ID })
	if i < 0 {
		return d, ErrNotFound
	}
	e.ExpiresAt = wholeSeconds(e.ExpiresAt)
	if err := e.Validate(); err != nil {
		return d, err
	}
	next.forgetCenterSet(next.Exclusions[i])
	next.Exclusions[i] = e
	return next, nil
}

// Directives returns the exclusions as WAF rules. Those of first have to be loaded before
// every other rule, so that they also reach the rules of phase 1. Those of last come
// from a rule file and stay behind the other rules (LoadedLast).
func (d Document) Directives() (first, last string) {
	var before, after strings.Builder
	for _, e := range d.Exclusions {
		if e.LoadedLast {
			after.WriteString(e.Directives())
		} else {
			before.WriteString(e.Directives())
		}
	}
	return before.String(), after.String()
}
