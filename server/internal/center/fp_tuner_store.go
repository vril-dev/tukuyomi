package center

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"tukuyomi/internal/wafblocks"
	"tukuyomi/internal/wafexclusion"
)

// A device has at most one task of FP Tuner: a proposal for one of its WAF blocks, and its
// approval. It is one JSON text in config_blobs. The Gateway gets it with its status.
const (
	fpTunerTaskBlobPrefix    = "center_fp_tuner_task:"
	fpTunerTaskSchemaVersion = 1
	fpTunerTaskWaitSecs      = int64(wafblocks.TaskWait / time.Second)

	// FPTunerTaskProposing and FPTunerTaskApplying wait for the Gateway, and
	// FPTunerTaskProposed for the operator. The others are final.
	FPTunerTaskProposing  = "proposing"
	FPTunerTaskProposed   = "proposed"
	FPTunerTaskNoProposal = "no_proposal"
	FPTunerTaskApplying   = "applying"
	FPTunerTaskApplied    = "applied"
	FPTunerTaskFailed     = "failed"
)

var (
	ErrFPTunerTaskInvalid  = errors.New("invalid FP Tuner request")
	ErrFPTunerTaskConflict = errors.New("the FP Tuner task of the device has changed")
)

type FPTunerApproval struct {
	PathMatch      string    `json:"path_match"`
	RuleHash       string    `json:"rule_hash"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
	ApprovedBy     string    `json:"approved_by"`
	ApprovedAtUnix int64     `json:"approved_at_unix"`
}

type FPTunerTask struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	State         string `json:"state"`
	// Group is the block as it was shown to the operator.
	Group           wafblocks.Group `json:"group"`
	RequestedBy     string          `json:"requested_by"`
	RequestedAtUnix int64           `json:"requested_at_unix"`
	// Proposal is the answer of the Gateway to the request.
	Proposal    *wafblocks.Result `json:"proposal,omitempty"`
	Approval    *FPTunerApproval  `json:"approval,omitempty"`
	ExclusionID int               `json:"exclusion_id,omitempty"`
	Duplicate   bool              `json:"duplicate,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// waitsSince returns the time since which the task waits for the Gateway, or 0.
func (t FPTunerTask) waitsSince() int64 {
	switch {
	case t.State == FPTunerTaskProposing:
		return t.RequestedAtUnix
	case t.State == FPTunerTaskApplying && t.Approval != nil:
		return t.Approval.ApprovedAtUnix
	default:
		return 0
	}
}

// Overdue reports whether the Gateway has not answered in time. Center then stops asking:
// an exclusion must not come into effect long after the approval.
func (t FPTunerTask) Overdue(now time.Time) bool {
	since := t.waitsSince()
	return since != 0 && now.Unix()-since >= fpTunerTaskWaitSecs
}

func fpTunerTaskKey(deviceID string) string {
	sum := sha256.Sum256([]byte(deviceID))
	return fpTunerTaskBlobPrefix + hex.EncodeToString(sum[:])
}

// loadFPTunerTask returns nil when the device has no task.
func loadFPTunerTask(ctx context.Context, q queryer, driver, deviceID string) (*FPTunerTask, string, error) {
	var raw, etag string
	err := q.QueryRowContext(ctx, `SELECT raw_text, etag FROM config_blobs WHERE config_key = `+placeholder(driver, 1), fpTunerTaskKey(deviceID)).Scan(&raw, &etag)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var task FPTunerTask
	if err := json.Unmarshal([]byte(raw), &task); err != nil {
		return nil, "", fmt.Errorf("FP Tuner task of device %s: %w", deviceID, err)
	}
	if task.SchemaVersion != fpTunerTaskSchemaVersion {
		return nil, "", fmt.Errorf("FP Tuner task of device %s: schema_version %d is not known", deviceID, task.SchemaVersion)
	}
	return &task, etag, nil
}

// changeFPTunerTask stores what change returns, or removes the task for nil. It fails when
// another request changed the task in between.
func changeFPTunerTask(ctx context.Context, deviceID string, change func(tx *sql.Tx, driver string, current *FPTunerTask) (*FPTunerTask, error)) (*FPTunerTask, error) {
	var next *FPTunerTask
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var device DeviceRecord
		if err := loadDeviceForUpdateTx(ctx, tx, driver, deviceID, &device); err != nil {
			return err
		}
		if device.Status != DeviceStatusApproved {
			return fmt.Errorf("%w: device %s is not approved", ErrFPTunerTaskInvalid, deviceID)
		}
		current, etag, err := loadFPTunerTask(ctx, tx, driver, deviceID)
		if err != nil {
			return err
		}
		if next, err = change(tx, driver, current); err != nil {
			return err
		}
		if err := writeFPTunerTaskTx(ctx, tx, driver, deviceID, etag, next); err != nil {
			return err
		}
		return tx.Commit()
	})
	return next, err
}

func writeFPTunerTaskTx(ctx context.Context, tx *sql.Tx, driver, deviceID, etag string, task *FPTunerTask) error {
	key := fpTunerTaskKey(deviceID)
	if task == nil {
		result, err := tx.ExecContext(ctx, `DELETE FROM config_blobs WHERE config_key = `+placeholder(driver, 1)+` AND etag = `+placeholder(driver, 2), key, etag)
		return oneFPTunerTaskChanged(result, err)
	}
	task.SchemaVersion = fpTunerTaskSchemaVersion
	raw, err := json.Marshal(task)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	nextETag := hex.EncodeToString(sum[:])
	if etag == "" {
		err := writeConfigBlobTx(ctx, tx, driver, key, string(raw), nextETag, false)
		if err != nil && isUniqueConstraintError(err) {
			return ErrFPTunerTaskConflict
		}
		return err
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `
UPDATE config_blobs
   SET raw_text = `+placeholder(driver, 1)+`,
       etag = `+placeholder(driver, 2)+`,
       updated_at_unix = `+placeholder(driver, 3)+`,
       updated_at = `+placeholder(driver, 4)+`
 WHERE config_key = `+placeholder(driver, 5)+`
   AND etag = `+placeholder(driver, 6), string(raw), nextETag, now.Unix(), now.Format(time.RFC3339Nano), key, etag)
	return oneFPTunerTaskChanged(result, err)
}

func oneFPTunerTaskChanged(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return errors.Join(ErrFPTunerTaskConflict, err)
	}
	return nil
}

// LoadFPTunerTask returns nil when the device has no task.
func LoadFPTunerTask(ctx context.Context, deviceID string) (*FPTunerTask, error) {
	var task *FPTunerTask
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		var device DeviceRecord
		if err := loadDeviceByIDTx(ctx, db, driver, deviceID, &device); err != nil {
			return err
		}
		var err error
		task, _, err = loadFPTunerTask(ctx, db, driver, deviceID)
		return err
	})
	return task, err
}

// StartFPTunerTask asks the Gateway for a proposal for a group of its last report.
func StartFPTunerTask(ctx context.Context, deviceID, groupID, actor string) (*FPTunerTask, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return changeFPTunerTask(ctx, deviceID, func(tx *sql.Tx, driver string, current *FPTunerTask) (*FPTunerTask, error) {
		now := time.Now().UTC()
		if current != nil && current.waitsSince() != 0 && !current.Overdue(now) {
			return nil, fmt.Errorf("%w: the Gateway still works on the last one", ErrFPTunerTaskConflict)
		}
		report, err := loadWAFBlocksReportTx(ctx, tx, driver, deviceID)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(report.Groups, func(group wafblocks.Group) bool { return group.ID == groupID })
		if i < 0 {
			return nil, fmt.Errorf("%w: the block is no longer in the list; load it again", ErrFPTunerTaskInvalid)
		}
		if !report.Groups[i].Proposable {
			return nil, fmt.Errorf("%w: no exclusion is possible for this block", ErrFPTunerTaskInvalid)
		}
		return &FPTunerTask{
			ID: hex.EncodeToString(id), State: FPTunerTaskProposing, Group: report.Groups[i],
			RequestedBy: clampString(actor, 191), RequestedAtUnix: now.Unix(),
		}, nil
	})
}

// ApproveFPTunerTask lets the Gateway apply its proposal with the scope that the operator
// chose. A zero expiry is none.
func ApproveFPTunerTask(ctx context.Context, deviceID, taskID, pathMatch string, expiresAt time.Time, actor string) (*FPTunerTask, error) {
	return changeFPTunerTask(ctx, deviceID, func(_ *sql.Tx, _ string, current *FPTunerTask) (*FPTunerTask, error) {
		now := time.Now().UTC()
		if current == nil || current.ID != taskID || current.State != FPTunerTaskProposed || current.Proposal == nil {
			return nil, ErrFPTunerTaskConflict
		}
		if !now.Before(current.Proposal.KeptUntil) {
			return nil, fmt.Errorf("%w: the Gateway no longer keeps this proposal; ask for a new one", ErrFPTunerTaskInvalid)
		}
		text, ok := current.Proposal.RuleText(pathMatch)
		if !ok {
			return nil, fmt.Errorf("%w: path_match must be %s or %s", ErrFPTunerTaskInvalid, wafexclusion.PathExact, wafexclusion.PathSubtree)
		}
		if err := wafexclusion.CheckExpiry(expiresAt, now); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFPTunerTaskInvalid, err)
		}
		current.State = FPTunerTaskApplying
		current.Approval = &FPTunerApproval{
			PathMatch: pathMatch, RuleHash: wafblocks.RuleHash(text), ApprovedBy: clampString(actor, 191), ApprovedAtUnix: now.Unix(),
		}
		if !expiresAt.IsZero() {
			current.Approval.ExpiresAt = expiresAt.UTC().Truncate(time.Second)
		}
		return current, nil
	})
}

// DismissFPTunerTask drops a proposal, or a task that is done. An approved one can be on its
// way to the Gateway, so it stays until there is a result or the time is over.
func DismissFPTunerTask(ctx context.Context, deviceID, taskID string) error {
	_, err := changeFPTunerTask(ctx, deviceID, func(_ *sql.Tx, _ string, current *FPTunerTask) (*FPTunerTask, error) {
		if current == nil || current.ID != taskID || current.State == FPTunerTaskApplying && !current.Overdue(time.Now()) {
			return nil, ErrFPTunerTaskConflict
		}
		return nil, nil
	})
	return err
}

// FPTunerTaskForDevice returns what the Gateway should do next, or nil.
func FPTunerTaskForDevice(ctx context.Context, deviceID string) (*wafblocks.Task, error) {
	var task *FPTunerTask
	if err := withCenterDB(ctx, func(db *sql.DB, driver string) (err error) {
		task, _, err = loadFPTunerTask(ctx, db, driver, deviceID)
		return err
	}); err != nil {
		return nil, err
	}
	if task == nil || task.waitsSince() == 0 || task.Overdue(time.Now()) {
		return nil, nil
	}
	if task.State == FPTunerTaskProposing {
		return &wafblocks.Task{ID: task.ID, Action: wafblocks.ActionPropose, Actor: task.RequestedBy, GroupID: task.Group.ID}, nil
	}
	return &wafblocks.Task{ID: task.ID, Action: wafblocks.ActionApply, Actor: task.Approval.ApprovedBy, RuleHash: task.Approval.RuleHash, ExpiresAt: task.Approval.ExpiresAt}, nil
}

// StoreFPTunerResult takes the result of a task that still waits for it.
func StoreFPTunerResult(ctx context.Context, deviceID string, raw []byte) error {
	result, err := wafblocks.ParseResult(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrFPTunerTaskInvalid, err)
	}
	_, err = changeFPTunerTask(ctx, deviceID, func(_ *sql.Tx, _ string, current *FPTunerTask) (*FPTunerTask, error) {
		waitsFor := map[string]string{FPTunerTaskProposing: wafblocks.ActionPropose, FPTunerTaskApplying: wafblocks.ActionApply}
		if current == nil || current.ID != result.TaskID || waitsFor[current.State] != result.Action {
			return nil, ErrFPTunerTaskConflict
		}
		switch result.Outcome {
		case wafblocks.OutcomeProposed:
			current.State, current.Proposal = FPTunerTaskProposed, &result
		case wafblocks.OutcomeNoProposal:
			current.State, current.Proposal = FPTunerTaskNoProposal, &result
		case wafblocks.OutcomeApplied:
			current.State, current.ExclusionID, current.Duplicate = FPTunerTaskApplied, result.ExclusionID, result.Duplicate
		default:
			current.State, current.Error = FPTunerTaskFailed, result.Error
		}
		return current, nil
	})
	return err
}
