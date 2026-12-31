package wafexclusion

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// MaxCenterSetBytes limits what a Gateway downloads. MaxExclusions of an ordinary size
// need a tenth of it.
const MaxCenterSetBytes = 2 << 20

var errCenterSetTooLarge = fmt.Errorf("the exclusions of Center exceed %d MiB for one device", MaxCenterSetBytes>>20)

// centerSet is what Center sends to a Gateway: every exclusion that the Gateway should
// have from Center.
type centerSet struct {
	SchemaVersion int         `json:"schema_version"`
	Exclusions    []Exclusion `json:"exclusions"`
}

// MarshalCenterSet returns the text of the set and its revision, a hash of the text.
func MarshalCenterSet(exclusions []Exclusion) (raw []byte, revision string, err error) {
	set := centerSet{SchemaVersion: SchemaVersion, Exclusions: append([]Exclusion{}, exclusions...)}
	if err := set.validate(); err != nil {
		return nil, "", err
	}
	if raw, err = json.Marshal(set); err != nil {
		return nil, "", err
	}
	if len(raw) > MaxCenterSetBytes {
		return nil, "", errCenterSetTooLarge
	}
	return raw, CenterSetRevision(raw), nil
}

func CenterSetRevision(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ParseCenterSet reads and checks a set. One exclusion that is not valid refuses all.
func ParseCenterSet(raw []byte) ([]Exclusion, error) {
	if len(raw) > MaxCenterSetBytes {
		return nil, errCenterSetTooLarge
	}
	var set centerSet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("read the exclusions of Center: %w", err)
	}
	if set.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf("%w (schema_version %d)", ErrUnknownSchema, set.SchemaVersion)
	}
	if err := set.validate(); err != nil {
		return nil, err
	}
	return set.Exclusions, nil
}

func (s centerSet) validate() error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("read the exclusions of Center: schema_version %d is not valid", s.SchemaVersion)
	}
	if len(s.Exclusions) > MaxExclusions {
		return ErrTooMany
	}
	ids := make(map[int]struct{}, len(s.Exclusions))
	for _, e := range s.Exclusions {
		if e.Origin != OriginCenter || e.ID != 0 {
			return fmt.Errorf("exclusion %d of Center: the origin is not valid", e.CenterID)
		}
		if e.PathMatch == PathPrefix {
			return fmt.Errorf("exclusion %d of Center: path_match %s is only for old exclusions of a Gateway", e.CenterID, PathPrefix)
		}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("exclusion %d of Center: %w", e.CenterID, err)
		}
		if _, ok := ids[e.CenterID]; ok {
			return fmt.Errorf("exclusion %d of Center: the ID is used twice", e.CenterID)
		}
		ids[e.CenterID] = struct{}{}
	}
	return nil
}

// ReplaceCenter returns the document with the set in place of all exclusions that came
// from Center before. Those of this Gateway stay as they are.
func (d Document) ReplaceCenter(revision string, set []Exclusion) (Document, error) {
	next := d.clone()
	next.CenterRevision = revision
	next.Exclusions = slices.DeleteFunc(next.Exclusions, func(e Exclusion) bool { return e.Origin == OriginCenter })
	for _, e := range set {
		if e.Origin != OriginCenter {
			return d, errors.New("an exclusion of the set is not from Center")
		}
		known := slices.IndexFunc(d.Exclusions, func(current Exclusion) bool {
			// Another Center can use the same center_id for something else.
			return current.Origin == OriginCenter && current.CenterID == e.CenterID && current.Host == e.Host && current.Scheme == e.Scheme &&
				current.Path == e.Path && slices.Equal(sortedTargets(current.Targets), sortedTargets(e.Targets))
		})
		if known < 0 {
			if _, err := next.append(e); err != nil {
				return d, fmt.Errorf("exclusion %d of Center: %w", e.CenterID, err)
			}
			continue
		}
		e.ID = d.Exclusions[known].ID
		if len(next.Exclusions) >= MaxExclusions {
			return d, fmt.Errorf("exclusion %d of Center: %w", e.CenterID, ErrTooMany)
		}
		next.Exclusions = append(next.Exclusions, e)
	}
	if err := next.validate(); err != nil {
		return d, err
	}
	return next, nil
}

// HasCenter reports whether an exclusion of the document came from Center.
func (d Document) HasCenter() bool {
	return slices.ContainsFunc(d.Exclusions, func(e Exclusion) bool { return e.Origin == OriginCenter })
}
