package center

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
)

func TestRemoteSSHRelayHubPairsGatewayAndOperator(t *testing.T) {
	hub := newRemoteSSHRelayHub()
	gatewayClient, gatewayServer := net.Pipe()
	operatorClient, operatorServer := net.Pipe()
	defer gatewayClient.Close()
	defer operatorClient.Close()

	errCh := make(chan error, 2)
	go func() {
		errCh <- hub.attach(context.Background(), "session-1", "gateway", gatewayServer)
	}()
	go func() {
		errCh <- hub.attach(context.Background(), "session-1", "operator", operatorServer)
	}()

	if _, err := operatorClient.Write([]byte("ping")); err != nil {
		t.Fatalf("operator write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(gatewayClient, got); err != nil {
		t.Fatalf("gateway read: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("gateway got %q want ping", string(got))
	}
	if _, err := gatewayClient.Write([]byte("pong")); err != nil {
		t.Fatalf("gateway write: %v", err)
	}
	if _, err := io.ReadFull(operatorClient, got); err != nil {
		t.Fatalf("operator read: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("operator got %q want pong", string(got))
	}
	_ = gatewayClient.Close()
	_ = operatorClient.Close()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("attach returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("relay attach did not return")
		}
	}
}

func TestRemoteSSHRelayHubClosesIdlePair(t *testing.T) {
	oldIdleTimeout := config.RemoteSSHIdleTimeout
	config.RemoteSSHIdleTimeout = 30 * time.Millisecond
	t.Cleanup(func() {
		config.RemoteSSHIdleTimeout = oldIdleTimeout
	})

	// The idle check runs on a one-second ticker. Run on the bubble's fake
	// clock so a stalled machine cannot delay it past the test's own deadline.
	synctest.Test(t, func(t *testing.T) {
		hub := newRemoteSSHRelayHub()
		gatewayClient, gatewayServer := net.Pipe()
		operatorClient, operatorServer := net.Pipe()
		defer gatewayClient.Close()
		defer operatorClient.Close()

		errCh := make(chan error, 2)
		go func() {
			errCh <- hub.attach(context.Background(), "idle-session-1", "gateway", gatewayServer)
		}()
		go func() {
			errCh <- hub.attach(context.Background(), "idle-session-1", "operator", operatorServer)
		}()

		for i := 0; i < 2; i++ {
			select {
			case err := <-errCh:
				if err == nil || !strings.Contains(err.Error(), "idle timeout") {
					t.Fatalf("attach error=%v want idle timeout", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("idle relay attach did not return")
			}
		}
	})
}

func TestRemoteSSHRelayHubTerminatesStartedPair(t *testing.T) {
	hub := newRemoteSSHRelayHub()
	gatewayClient, gatewayServer := net.Pipe()
	operatorClient, operatorServer := net.Pipe()
	defer gatewayClient.Close()
	defer operatorClient.Close()

	errCh := make(chan error, 2)
	go func() {
		errCh <- hub.attach(context.Background(), "terminate-started", "gateway", gatewayServer)
	}()
	go func() {
		errCh <- hub.attach(context.Background(), "terminate-started", "operator", operatorServer)
	}()
	if _, err := operatorClient.Write([]byte("ping")); err != nil {
		t.Fatalf("operator write before terminate: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(gatewayClient, got); err != nil {
		t.Fatalf("gateway read before terminate: %v", err)
	}
	if !hub.terminate("terminate-started", "operator terminated") {
		t.Fatal("terminate should find started relay pair")
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err == nil || !strings.Contains(err.Error(), "operator terminated") {
				t.Fatalf("attach error=%v want operator terminated", err)
			}
		case <-time.After(time.Second):
			t.Fatal("terminated relay attach did not return")
		}
	}
}

func TestRemoteSSHRelayHubTerminatesWaitingPair(t *testing.T) {
	hub := newRemoteSSHRelayHub()
	gatewayClient, gatewayServer := net.Pipe()
	defer gatewayClient.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- hub.attach(context.Background(), "terminate-waiting", "gateway", gatewayServer)
	}()
	deadline := time.After(time.Second)
	for {
		hub.mu.Lock()
		_, registered := hub.sessions["terminate-waiting"]
		hub.mu.Unlock()
		if registered {
			break
		}
		select {
		case <-deadline:
			t.Fatal("waiting relay pair was not registered")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if !hub.terminate("terminate-waiting", "operator terminated") {
		t.Fatal("terminate should find waiting relay pair")
	}
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "operator terminated") {
			t.Fatalf("attach error=%v want operator terminated", err)
		}
	case <-time.After(time.Second):
		t.Fatal("terminated waiting relay attach did not return")
	}
}

func TestRemoteSSHOperatorStreamRequiresAdminAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerDeviceEnrollmentRoutes(r, RuntimeConfig{})

	req := httptest.NewRequest(http.MethodGet, "/v1/remote-ssh/operator-stream", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", remoteSSHUpgradeProtocol)
	req.Header.Set("X-Tukuyomi-Remote-SSH-Session-ID", "session-1")
	req.Header.Set("X-Tukuyomi-Remote-SSH-Attach-Token", "attach-token")
	rec := httptest.NewRecorder()

	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want %d body=%q", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

// startRemoteSSHRelayForTest attaches both sides of a session to the relay hub
// and returns the two peers and the results of the two attach calls.
func startRemoteSSHRelayForTest(t *testing.T, sessionID string) (gateway, operator net.Conn, attached <-chan error) {
	t.Helper()
	gatewayClient, gatewayServer := net.Pipe()
	operatorClient, operatorServer := net.Pipe()
	t.Cleanup(func() {
		_ = gatewayClient.Close()
		_ = operatorClient.Close()
	})
	errCh := make(chan error, 2)
	go func() { errCh <- remoteSSHRelayHub.attach(context.Background(), sessionID, "gateway", gatewayServer) }()
	go func() { errCh <- remoteSSHRelayHub.attach(context.Background(), sessionID, "operator", operatorServer) }()
	return gatewayClient, operatorClient, errCh
}

func relayCarriesDataForTest(t *testing.T, gateway, operator net.Conn) bool {
	t.Helper()
	// A closed pipe refuses the deadline: nothing is carried then.
	if err := operator.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return false
	}
	if _, err := operator.Write([]byte("ping")); err != nil {
		return false
	}
	if err := gateway.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return false
	}
	got := make([]byte, 4)
	_, err := io.ReadFull(gateway, got)
	return err == nil && string(got) == "ping"
}

func TestRevokingDeviceEndsRunningRemoteSSHRelay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	sessions := map[string]RemoteSSHSessionRecord{}
	for _, deviceID := range []string{"edge-remote-revoked", "edge-remote-kept"} {
		insertRemoteSSHApprovedDeviceForTest(t, deviceID)
		if _, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: deviceID, Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: 1000}); err != nil {
			t.Fatalf("UpsertRemoteSSHPolicy: %v", err)
		}
		session, err := CreateRemoteSSHSession(ctx, RemoteSSHSessionCreate{DeviceID: deviceID, Reason: "maintenance", OperatorPublicKey: remoteSSHPublicKeyForTest(t), CreatedAtUnix: time.Now().UTC().Unix()})
		if err != nil {
			t.Fatalf("CreateRemoteSSHSession: %v", err)
		}
		sessions[deviceID] = session
	}
	revokedGateway, revokedOperator, revokedAttached := startRemoteSSHRelayForTest(t, sessions["edge-remote-revoked"].SessionID)
	keptGateway, keptOperator, _ := startRemoteSSHRelayForTest(t, sessions["edge-remote-kept"].SessionID)
	if !relayCarriesDataForTest(t, revokedGateway, revokedOperator) || !relayCarriesDataForTest(t, keptGateway, keptOperator) {
		t.Fatal("the relays do not carry data before the revocation")
	}

	router := gin.New()
	router.POST("/devices/:device_id/revoke", postCenterDeviceRevoke)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/devices/edge-remote-revoked/revoke", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke code=%d body=%s", rec.Code, rec.Body.String())
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-revokedAttached:
			if err == nil || !strings.Contains(err.Error(), "device revoked") {
				t.Fatalf("attach error=%v, want the relay to end because the device was revoked", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the relay of the revoked device is still running")
		}
	}
	record, _, found, err := loadRemoteSSHSessionForTest(ctx, sessions["edge-remote-revoked"].SessionID)
	if err != nil || !found || record.Status != RemoteSSHSessionStatusTerminated || record.CloseReason != "device revoked" {
		t.Fatalf("session of the revoked device: %+v found=%v err=%v", record, found, err)
	}
	if !relayCarriesDataForTest(t, keptGateway, keptOperator) {
		t.Fatal("the relay of another, approved device was ended")
	}
	if record, _, _, _ := loadRemoteSSHSessionForTest(ctx, sessions["edge-remote-kept"].SessionID); record.Status != RemoteSSHSessionStatusPending {
		t.Fatalf("session of the approved device changed: %+v", record)
	}
}

func TestClosingRemoteSSHSessionEndsItsRelay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	insertRemoteSSHApprovedDeviceForTest(t, "edge-remote-closed")
	if _, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: "edge-remote-closed", Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: 1000}); err != nil {
		t.Fatalf("UpsertRemoteSSHPolicy: %v", err)
	}
	session, err := CreateRemoteSSHSession(ctx, RemoteSSHSessionCreate{DeviceID: "edge-remote-closed", Reason: "maintenance", OperatorPublicKey: remoteSSHPublicKeyForTest(t), CreatedAtUnix: time.Now().UTC().Unix()})
	if err != nil {
		t.Fatalf("CreateRemoteSSHSession: %v", err)
	}
	gateway, operator, attached := startRemoteSSHRelayForTest(t, session.SessionID)
	if !relayCarriesDataForTest(t, gateway, operator) {
		t.Fatal("the relay does not carry data before the session is closed")
	}
	router := gin.New()
	router.POST("/sessions/:session_id/close", postCenterRemoteSSHSessionClose)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sessions/"+session.SessionID+"/close", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("close code=%d body=%s", rec.Code, rec.Body.String())
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-attached:
			if err == nil || !strings.Contains(err.Error(), "operator closed") {
				t.Fatalf("attach error=%v, want the relay to end because the operator closed the session", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the relay of the closed session is still running")
		}
	}
}

func loadRemoteSSHSessionForTest(ctx context.Context, sessionID string) (RemoteSSHSessionRecord, string, bool, error) {
	var rec RemoteSSHSessionRecord
	var token string
	var found bool
	err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
		var err error
		rec, token, found, err = loadRemoteSSHSessionByIDTx(ctx, db, driver, sessionID)
		return err
	})
	return rec, token, found, err
}

func TestRemoteSSHRelayHubRefusesTerminatedSession(t *testing.T) {
	hub := newRemoteSSHRelayHub()
	if hub.terminate("terminated-before-join", "device revoked") {
		t.Fatal("no relay pair was running")
	}
	client, server := net.Pipe()
	defer client.Close()
	// Without the memory the gateway would wait for the operator.
	attached := make(chan error, 1)
	go func() { attached <- hub.attach(context.Background(), "terminated-before-join", "gateway", server) }()
	select {
	case err := <-attached:
		if err == nil || !strings.Contains(err.Error(), "device revoked") {
			t.Fatalf("attach error=%v, want a refusal because the session was terminated", err)
		}
	case <-time.After(2 * time.Second):
		_ = server.Close()
		t.Fatal("a terminated session joined the relay hub")
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the refused connection must be closed, read error=%v", err)
	}

	// The memory ends: a hub does not refuse a session id for ever.
	hub.mu.Lock()
	termination := hub.terminated["terminated-before-join"]
	termination.until = time.Now().Add(-time.Second)
	hub.terminated["terminated-before-join"] = termination
	hub.mu.Unlock()
	pair, err := hub.add("terminated-before-join", "gateway", server)
	if err != nil || pair == nil {
		t.Fatalf("add after the memory ended: pair=%v err=%v", pair, err)
	}
}

// Both stream handlers check the session in the database, hijack the connection
// and only then join the hub. A revocation that lands in between must stop them.
func TestRevokedDeviceCannotJoinRelayAfterTheDatabaseCheck(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	deviceID := "edge-remote-race"
	insertRemoteSSHApprovedDeviceForTest(t, deviceID)
	if _, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: deviceID, Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: 1000}); err != nil {
		t.Fatal(err)
	}
	session, err := CreateRemoteSSHSession(ctx, RemoteSSHSessionCreate{DeviceID: deviceID, Reason: "maintenance", OperatorPublicKey: remoteSSHPublicKeyForTest(t), CreatedAtUnix: time.Now().UTC().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	hostPub, hostFP := remoteSSHHostPublicKeyForTest(t)
	if _, err := AttachRemoteSSHOperator(ctx, RemoteSSHOperatorAttach{SessionID: session.SessionID, AttachToken: session.AttachToken, AttachedAtUnix: time.Now().UTC().Unix()}); err != nil {
		t.Fatal(err)
	}
	if _, err := AttachRemoteSSHGateway(ctx, RemoteSSHGatewayAttach{SessionID: session.SessionID, DeviceID: deviceID, GatewayHostKeyFingerprintSHA256: hostFP, GatewayHostPublicKey: hostPub, AttachedAtUnix: time.Now().UTC().Unix()}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.POST("/devices/:device_id/revoke", postCenterDeviceRevoke)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/devices/"+deviceID+"/revoke", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke code=%d body=%s", rec.Code, rec.Body.String())
	}

	// The two handlers reach the hub now.
	gateway, operator, attached := startRemoteSSHRelayForTest(t, session.SessionID)
	for i := 0; i < 2; i++ {
		select {
		case err := <-attached:
			if err == nil || !strings.Contains(err.Error(), "device revoked") {
				t.Fatalf("attach error=%v, want a refusal because the device was revoked", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a relay of a revoked device is running")
		}
	}
	if relayCarriesDataForTest(t, gateway, operator) {
		t.Fatal("the relay of a revoked device carries data")
	}
}

// failingHijacker is a ResponseWriter whose connection cannot be taken over.
type failingHijacker struct{ *httptest.ResponseRecorder }

func (failingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, errors.New("hijack failed")
}

// A side of a session can attach only once, so a session whose stream could not
// be switched over is of no more use and must not keep the slot of the device.
func TestRemoteSSHStreamClosesSessionWhenUpgradeFails(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupRemoteSSHStoreTest(t)
	ctx := context.Background()
	deviceID := "edge-remote-upgrade"
	fixture := signedEnrollmentFixtureForTest(t, deviceID, "key-1", "nonce-remote-upgrade", time.Now().UTC())
	publicKeyPEM, err := base64.StdEncoding.DecodeString(fixture.Request.PublicKeyPEMB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BootstrapApprovedDevice(ctx, BootstrapApprovedDeviceInput{
		DeviceID:                   deviceID,
		KeyID:                      fixture.Request.KeyID,
		PublicKeyPEM:               string(publicKeyPEM),
		PublicKeyFingerprintSHA256: fixture.Fingerprint,
		Actor:                      "test",
	}); err != nil {
		t.Fatalf("BootstrapApprovedDevice: %v", err)
	}
	if _, err := UpsertRemoteSSHPolicy(ctx, RemoteSSHPolicyUpdate{DeviceID: deviceID, Enabled: true, MaxTTLSec: 600, RequireReason: true, UpdatedAtUnix: 1000}); err != nil {
		t.Fatal(err)
	}
	hostPub, hostFP := remoteSSHHostPublicKeyForTest(t)
	// The device allows one session at a time, so the second case can only
	// create its session when the first one was closed.
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		headers func(RemoteSSHSessionRecord) map[string]string
	}{
		{"gateway", getRemoteSSHGatewayStream, func(session RemoteSSHSessionRecord) map[string]string {
			timestamp := time.Now().UTC().Format(time.RFC3339Nano)
			nonce := "nonce-remote-upgrade-stream"
			bodyHash := remoteSSHGatewayStreamBodyHash(session.SessionID, hostFP, hostPub)
			signature := ed25519.Sign(fixture.PrivateKey, []byte(signedEnvelopeMessage(deviceID, fixture.Request.KeyID, timestamp, nonce, bodyHash)))
			return map[string]string{
				"X-Tukuyomi-Device-ID":                              deviceID,
				"X-Tukuyomi-Key-ID":                                 fixture.Request.KeyID,
				"X-Tukuyomi-Public-Key-Fingerprint-SHA256":          fixture.Fingerprint,
				"X-Tukuyomi-Remote-SSH-Session-ID":                  session.SessionID,
				"X-Tukuyomi-Remote-SSH-Host-Key-Fingerprint-SHA256": hostFP,
				"X-Tukuyomi-Remote-SSH-Host-Public-Key":             hostPub,
				"X-Tukuyomi-Timestamp":                              timestamp,
				"X-Tukuyomi-Nonce":                                  nonce,
				"X-Tukuyomi-Body-Hash":                              bodyHash,
				"X-Tukuyomi-Signature":                              base64.StdEncoding.EncodeToString(signature),
			}
		}},
		{"operator", getRemoteSSHOperatorStream, func(session RemoteSSHSessionRecord) map[string]string {
			return map[string]string{
				"X-Tukuyomi-Remote-SSH-Session-ID":   session.SessionID,
				"X-Tukuyomi-Remote-SSH-Attach-Token": session.AttachToken,
			}
		}},
	} {
		session, err := CreateRemoteSSHSession(ctx, RemoteSSHSessionCreate{DeviceID: deviceID, Reason: "maintenance", OperatorPublicKey: remoteSSHPublicKeyForTest(t), CreatedAtUnix: time.Now().UTC().Unix()})
		if err != nil {
			t.Fatalf("%s: CreateRemoteSSHSession: %v", tc.name, err)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/remote-ssh/"+tc.name+"-stream", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", remoteSSHUpgradeProtocol)
		for name, value := range tc.headers(session) {
			req.Header.Set(name, value)
		}
		peer := "gateway"
		if tc.name == "gateway" {
			peer = "operator"
		}
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		pair, err := remoteSSHRelayHub.add(session.SessionID, peer, server)
		if err != nil {
			t.Fatal(err)
		}
		defer remoteSSHRelayHub.terminate(session.SessionID, "test")
		c, _ := gin.CreateTestContext(failingHijacker{httptest.NewRecorder()})
		c.Request = req
		tc.handler(c)

		select {
		case <-pair.done:
			if err := pair.closeErr(); err == nil || err.Error() != "hijack failed" {
				t.Errorf("%s: peer error=%v", tc.name, err)
			}
		default:
			t.Errorf("%s: waiting peer still attached", tc.name)
		}
		record, _, found, err := loadRemoteSSHSessionForTest(ctx, session.SessionID)
		if err != nil || !found || record.Status != RemoteSSHSessionStatusClosed || record.CloseReason != "hijack failed" {
			t.Fatalf("%s: session after a failed upgrade: status=%q reason=%q found=%v err=%v", tc.name, record.Status, record.CloseReason, found, err)
		}
	}
}

func TestRemoteSSHRelayActivityUsesElapsedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := newRemoteSSHRelayHub()
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		pair, err := hub.add("activity", "gateway", server)
		if err != nil {
			t.Fatal(err)
		}
		defer hub.terminate("activity", "test")
		if last := pair.lastActivity.Load(); last != 0 {
			t.Errorf("initial activity=%d want zero", last)
		}
		<-time.After(3 * time.Second)
		pair.markActivity()
		if last := pair.lastActivity.Load(); time.Duration(last) != 3*time.Second {
			t.Errorf("activity=%d want 3s", last)
		}
	})
}
