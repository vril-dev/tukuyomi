package center

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ErrDeviceRequestReplay reports a signed device request that was accepted
// before.
var ErrDeviceRequestReplay = errors.New("device request replay rejected")

// deviceSignature is what makes a signed device request unique. The headers and
// the body of an upload are signed on their own, so scope tells them apart.
type deviceSignature struct {
	Scope     string
	DeviceID  string
	KeyID     string
	Nonce     string
	Timestamp string
}

// deviceRequestNonceSession stands in session_id. The table holds the accepted
// nonces of a Gateway, which a Center does not have. A Center keeps those of its
// devices there, so the schema stays that of 1.7.6 and an update can be undone.
const deviceRequestNonceSession = "device-request"

const (
	deviceSignatureScopeBody    = "body"
	deviceSignatureScopeHeaders = "headers"
)

// AcceptDeviceSignature records a verified signature until its time window ends
// and refuses it the second time, as the Gateway does with Remote SSH sessions.
func AcceptDeviceSignature(ctx context.Context, sig deviceSignature, now time.Time) error {
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(sig.Timestamp))
	if err != nil {
		return ErrInvalidEnrollment
	}
	sum := sha256.Sum256([]byte("device-request-nonce\n" + sig.Scope + "\n" + strings.TrimSpace(sig.DeviceID) + "\n" + strings.TrimSpace(sig.KeyID) + "\n" + strings.TrimSpace(sig.Nonce)))
	nonceHash := hex.EncodeToString(sum[:])
	// One second more, because the columns hold whole seconds.
	expiresAt := ts.Add(enrollmentFreshness + time.Second).Unix()
	return withCenterDB(ctx, func(db *sql.DB, driver string) error {
		if _, err := db.ExecContext(ctx, `
DELETE FROM remote_ssh_accepted_nonces
 WHERE expires_at_unix <= `+placeholder(driver, 1), now.Unix()); err != nil {
			return err
		}
		_, insertErr := db.ExecContext(ctx, `
INSERT INTO remote_ssh_accepted_nonces (nonce_hash, session_id, expires_at_unix, accepted_at_unix)
VALUES (`+placeholders(driver, 4, 1)+`)`, nonceHash, deviceRequestNonceSession, expiresAt, now.Unix())
		if insertErr == nil {
			return nil
		}
		var known int
		if err := db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM remote_ssh_accepted_nonces
 WHERE nonce_hash = `+placeholder(driver, 1), nonceHash).Scan(&known); err == nil && known > 0 {
			return ErrDeviceRequestReplay
		}
		return insertErr
	})
}

// acceptDeviceRequest answers a replayed request and reports whether the
// handler may go on.
func acceptDeviceRequest(c *gin.Context, sig deviceSignature) bool {
	err := AcceptDeviceSignature(c.Request.Context(), sig, time.Now().UTC())
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrDeviceRequestReplay):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": ErrDeviceRequestReplay.Error()})
	default:
		log.Printf("[CENTER][DEVICE][ERROR] record device request: %v", err)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "failed to record device request"})
	}
	return false
}
