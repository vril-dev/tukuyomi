package handler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tukuyomi/internal/config"
)

func TestEnsureEdgeRemoteSSHHostSignerPersistsKey(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "remote-ssh.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 0); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	first, firstFP, err := ensureEdgeRemoteSSHHostSigner(context.Background())
	if err != nil {
		t.Fatalf("ensureEdgeRemoteSSHHostSigner first: %v", err)
	}
	second, secondFP, err := ensureEdgeRemoteSSHHostSigner(context.Background())
	if err != nil {
		t.Fatalf("ensureEdgeRemoteSSHHostSigner second: %v", err)
	}
	if firstFP == "" || len(firstFP) != 64 || firstFP != secondFP {
		t.Fatalf("fingerprints first=%q second=%q", firstFP, secondFP)
	}
	if string(first.PublicKey().Marshal()) != string(second.PublicKey().Marshal()) {
		t.Fatal("persisted host signer changed between loads")
	}
}

func TestVerifyEdgeRemoteSSHDeviceSessionRequiresSignatureAndRejectsReplay(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "remote-ssh-nonce.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 0); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	centerPublicKey, centerPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey center: %v", err)
	}
	centerPublicKeyText := "ed25519:" + base64.StdEncoding.EncodeToString(centerPublicKey)
	oldSigningKey := config.RemoteSSHGatewayCenterSigningPublicKey
	config.RemoteSSHGatewayCenterSigningPublicKey = centerPublicKeyText
	t.Cleanup(func() {
		config.RemoteSSHGatewayCenterSigningPublicKey = oldSigningKey
	})

	operatorPublicKey, operatorFP := edgeRemoteSSHPublicKeyForTest(t)
	now := time.Now().UTC().Unix()
	session := edgeRemoteSSHDeviceSession{
		DeviceID:                           "edge-verify-1",
		SessionID:                          "session-verify-1",
		OperatorPublicKey:                  operatorPublicKey,
		OperatorPublicKeyFingerprintSHA256: operatorFP,
		ExpiresAtUnix:                      now + 120,
		CreatedAtUnix:                      now,
		Nonce:                              "nonce-verify-1",
		CenterSigningPublicKey:             centerPublicKeyText,
	}
	session.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(centerPrivateKey, []byte(edgeRemoteSSHDeviceSessionSignedMessage(session))))
	identity := edgeDeviceIdentityRecord{DeviceID: session.DeviceID, CenterURL: "https://center.example.test"}

	if err := verifyEdgeRemoteSSHDeviceSession(context.Background(), identity, session); err != nil {
		t.Fatalf("verifyEdgeRemoteSSHDeviceSession: %v", err)
	}
	if err := verifyEdgeRemoteSSHDeviceSession(context.Background(), identity, session); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("expected replay rejection, got %v", err)
	}

	tampered := session
	tampered.SessionID = "session-verify-2"
	tampered.Nonce = "nonce-verify-2"
	tampered.CenterSigningPublicKey = "ed25519:" + base64.StdEncoding.EncodeToString(bytesOfLengthForTest(ed25519.PublicKeySize, 0x42))
	if err := verifyEdgeRemoteSSHDeviceSession(context.Background(), identity, tampered); err == nil || !strings.Contains(err.Error(), "signing key mismatch") {
		t.Fatalf("expected signing key mismatch, got %v", err)
	}
}

func TestVerifyEdgeRemoteSSHDeviceSessionRefreshesRotatedCenterSigningKey(t *testing.T) {
	cfgPath := writeSettingsConfigFixture(t)
	restoreConfig := saveConfigFilePathForTest(t, cfgPath)
	t.Cleanup(restoreConfig)
	initSettingsDBStoreForTest(t)

	stalePublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey stale center: %v", err)
	}
	rotatedPublicKey, rotatedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey rotated center: %v", err)
	}
	staleCenterKey := "ed25519:" + base64.StdEncoding.EncodeToString(stalePublicKey)
	rotatedCenterKey := "ed25519:" + base64.StdEncoding.EncodeToString(rotatedPublicKey)

	oldAllowInsecureDefaults := config.AllowInsecureDefaults
	oldSigningKey := config.RemoteSSHGatewayCenterSigningPublicKey
	config.AllowInsecureDefaults = true
	config.RemoteSSHGatewayCenterSigningPublicKey = staleCenterKey
	t.Cleanup(func() {
		config.AllowInsecureDefaults = oldAllowInsecureDefaults
		config.RemoteSSHGatewayCenterSigningPublicKey = oldSigningKey
	})

	signingKeyCalls := 0
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/remote-ssh/signing-key" {
			t.Fatalf("path=%q", r.URL.Path)
		}
		signingKeyCalls++
		_, _ = w.Write([]byte(`{"public_key":` + quoteJSON(rotatedCenterKey) + `,"algorithm":"ed25519"}`))
	}))
	t.Cleanup(center.Close)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("logs stats store is not initialized")
	}
	if err := upsertEdgeDeviceIdentity(store, edgeDeviceIdentityRecord{
		DeviceID:         "edge-refresh-1",
		KeyID:            "default",
		EnrollmentStatus: edgeEnrollmentStatusApproved,
		CenterURL:        center.URL,
	}); err != nil {
		t.Fatalf("upsert identity: %v", err)
	}

	operatorPublicKey, operatorFP := edgeRemoteSSHPublicKeyForTest(t)
	now := time.Now().UTC().Unix()
	session := edgeRemoteSSHDeviceSession{
		DeviceID:                           "edge-refresh-1",
		SessionID:                          "session-refresh-1",
		OperatorPublicKey:                  operatorPublicKey,
		OperatorPublicKeyFingerprintSHA256: operatorFP,
		ExpiresAtUnix:                      now + 120,
		CreatedAtUnix:                      now,
		Nonce:                              "nonce-refresh-1",
		CenterSigningPublicKey:             rotatedCenterKey,
	}
	session.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(rotatedPrivateKey, []byte(edgeRemoteSSHDeviceSessionSignedMessage(session))))
	identity := edgeDeviceIdentityRecord{DeviceID: session.DeviceID, CenterURL: center.URL, EnrollmentStatus: edgeEnrollmentStatusApproved}

	if err := verifyEdgeRemoteSSHDeviceSession(context.Background(), identity, session); err != nil {
		t.Fatalf("verifyEdgeRemoteSSHDeviceSession: %v", err)
	}
	if signingKeyCalls != 1 {
		t.Fatalf("signingKeyCalls=%d want 1", signingKeyCalls)
	}
	if config.RemoteSSHGatewayCenterSigningPublicKey != rotatedCenterKey {
		t.Fatalf("runtime center signing key=%q want %q", config.RemoteSSHGatewayCenterSigningPublicKey, rotatedCenterKey)
	}
	saved, err := loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("loadSettingsAppConfigOnly: %v", err)
	}
	if saved.RemoteSSH.Gateway.CenterSigningPublicKey != rotatedCenterKey {
		t.Fatalf("saved center signing key=%q want %q", saved.RemoteSSH.Gateway.CenterSigningPublicKey, rotatedCenterKey)
	}
}

func TestCenterRemoteSSHGatewayStreamURLRejectsHTTPByDefault(t *testing.T) {
	oldAllowInsecureDefaults := config.AllowInsecureDefaults
	config.AllowInsecureDefaults = false
	t.Cleanup(func() {
		config.AllowInsecureDefaults = oldAllowInsecureDefaults
	})

	if _, err := centerRemoteSSHGatewayStreamURL("http://center.example.test"); err == nil {
		t.Fatal("expected http center URL rejection")
	}
	got, err := centerRemoteSSHGatewayStreamURL("http://127.0.0.1:9092/base")
	if err != nil {
		t.Fatalf("centerRemoteSSHGatewayStreamURL with loopback http: %v", err)
	}
	if got != "http://127.0.0.1:9092/base/v1/remote-ssh/gateway-stream" {
		t.Fatalf("loopback url=%q", got)
	}
	signingKeyURL, err := centerRemoteSSHSigningKeyURL("http://[::1]:9092/base")
	if err != nil {
		t.Fatalf("centerRemoteSSHSigningKeyURL with IPv6 loopback http: %v", err)
	}
	if signingKeyURL != "http://[::1]:9092/base/v1/remote-ssh/signing-key" {
		t.Fatalf("loopback signing key url=%q", signingKeyURL)
	}
	config.AllowInsecureDefaults = true
	got, err = centerRemoteSSHGatewayStreamURL("http://center.example.test/base")
	if err != nil {
		t.Fatalf("centerRemoteSSHGatewayStreamURL with insecure defaults: %v", err)
	}
	if got != "http://center.example.test/base/v1/remote-ssh/gateway-stream" {
		t.Fatalf("url=%q", got)
	}
}

func TestBuildEdgeRemoteSSHShellEnvDoesNotInheritProcessEnvironment(t *testing.T) {
	t.Setenv("TUKUYOMI_SECRET_SHOULD_NOT_LEAK", "secret")
	t.Setenv("LD_PRELOAD", "/tmp/injected.so")

	env := buildEdgeRemoteSSHShellEnv("xterm-256color", "")
	joined := "\x00" + strings.Join(env, "\x00") + "\x00"
	for _, forbidden := range []string{"TUKUYOMI_SECRET_SHOULD_NOT_LEAK=", "LD_PRELOAD="} {
		if strings.Contains(joined, "\x00"+forbidden) {
			t.Fatalf("environment leaked forbidden variable %q: %v", forbidden, env)
		}
	}
	if !strings.Contains(joined, "\x00TERM=xterm-256color\x00") || !strings.Contains(joined, "\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00") {
		t.Fatalf("minimal shell environment missing required values: %v", env)
	}
}

func edgeRemoteSSHPublicKeyForTest(t *testing.T) (string, string) {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey operator: %v", err)
	}
	sshPublicKey, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublicKey))), remoteSSHPublicKeyFingerprintHex(sshPublicKey)
}

func bytesOfLengthForTest(length int, value byte) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = value
	}
	return out
}

func remoteSSHTestKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// dialEdgeRemoteSSHForTest runs serveEdgeRemoteSSHConn on one loopback
// connection and connects to it with an SSH client configured like the
// Center web terminal client (newRemoteSSHWebTerminalSSHClient).
func dialEdgeRemoteSSHForTest(t *testing.T, hostSigner ssh.Signer, operatorPublicKey string, auth []ssh.AuthMethod) (*ssh.Client, <-chan error, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			done <- err
			return
		}
		done <- serveEdgeRemoteSSHConn(ctx, conn, edgeRemoteSSHDeviceSession{OperatorPublicKey: operatorPublicKey}, hostSigner)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, "tukuyomi-remote-ssh-web", &ssh.ClientConfig{
		User: "tukuyomi",
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if string(key.Marshal()) != string(hostSigner.PublicKey().Marshal()) {
				return errors.New("remote ssh gateway host key mismatch")
			}
			return nil
		},
		Timeout: 15 * time.Second,
	})
	if err != nil {
		_ = conn.Close()
		return nil, done, err
	}
	return ssh.NewClient(cc, chans, reqs), done, nil
}

// A real SSH handshake against the Gateway side of Remote SSH, so that an
// update of golang.org/x/crypto/ssh is checked by the tests and not only by
// a compile.
func TestEdgeRemoteSSHHandshake(t *testing.T) {
	hostSigner, _ := remoteSSHTestKey(t)
	operatorSigner, operatorPublicKey := remoteSSHTestKey(t)
	otherSigner, _ := remoteSSHTestKey(t)

	t.Run("operator key", func(t *testing.T) {
		client, done, err := dialEdgeRemoteSSHForTest(t, hostSigner, operatorPublicKey, []ssh.AuthMethod{ssh.PublicKeys(operatorSigner)})
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
		ch, reqs, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("open session: %v", err)
		}
		go ssh.DiscardRequests(reqs)
		if ok, err := ch.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{"A", "B"})); err != nil || ok {
			t.Fatalf("env request: ok=%v err=%v, want refused", ok, err)
		}
		_ = ch.Close()
		_, _, err = client.OpenChannel("direct-tcpip", ssh.Marshal(struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}{"127.0.0.1", 22, "127.0.0.1", 1}))
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.UnknownChannelType {
			t.Fatalf("direct-tcpip: err=%v, want UnknownChannelType", err)
		}
		_ = client.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("server returned %v after the client closed", err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("server did not return after the client closed")
		}
		opened := make(chan error, 1)
		go func() { _, _, err := client.OpenChannel("session", nil); opened <- err }()
		select {
		case err := <-opened:
			if err == nil {
				t.Fatal("OpenChannel on a closed connection succeeded")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("OpenChannel on a closed connection did not return")
		}
	})

	t.Run("other key only", func(t *testing.T) {
		client, done, err := dialEdgeRemoteSSHForTest(t, hostSigner, operatorPublicKey, []ssh.AuthMethod{ssh.PublicKeys(otherSigner)})
		if err == nil {
			_ = client.Close()
			t.Fatal("handshake with a key that is not the operator's succeeded")
		}
		if !strings.Contains(err.Error(), "unable to authenticate") {
			t.Fatalf("handshake error: %v", err)
		}
		if serverErr := <-done; serverErr == nil {
			t.Fatal("server accepted a connection that failed authentication")
		}
	})

	t.Run("other key before the operator key", func(t *testing.T) {
		client, _, err := dialEdgeRemoteSSHForTest(t, hostSigner, operatorPublicKey, []ssh.AuthMethod{ssh.PublicKeys(otherSigner, operatorSigner)})
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
		_ = client.Close()
	})

	t.Run("rejected key attempts are bounded", func(t *testing.T) {
		signers := make([]ssh.Signer, 0, 31)
		for i := 0; i < 30; i++ {
			s, _ := remoteSSHTestKey(t)
			signers = append(signers, s)
		}
		signers = append(signers, operatorSigner)
		client, _, err := dialEdgeRemoteSSHForTest(t, hostSigner, operatorPublicKey, []ssh.AuthMethod{ssh.PublicKeys(signers...)})
		if err == nil {
			_ = client.Close()
			t.Fatal("30 rejected keys were tried on one connection before the operator key")
		}
	})
}
