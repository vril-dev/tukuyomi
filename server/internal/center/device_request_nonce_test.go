package center

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSignedDeviceRequestIsAcceptedOnce(t *testing.T) {
	router, fixture, other := newDeviceUploadSignatureTestRouter(t, false)
	now := time.Now().UTC()
	status := func(f signedEnrollmentFixture, nonce string) int {
		t.Helper()
		body, err := json.Marshal(signedDeviceStatusForTest(t, f, nonce, now))
		if err != nil {
			t.Fatal(err)
		}
		return serveDeviceUploadForTest(router, "/v1/device-status", nil, bytes.NewReader(body)).Code
	}
	if code := status(fixture, "nonce-once"); code != http.StatusOK {
		t.Fatalf("first request=%d", code)
	}
	if code := status(fixture, "nonce-once"); code != http.StatusConflict {
		t.Fatalf("same request again=%d want 409", code)
	}
	if code := status(other, "nonce-once"); code != http.StatusOK {
		t.Fatalf("same nonce of another device=%d", code)
	}

	// The headers and the body of an upload are signed one by one.
	const endpoint = "/v1/device-config-snapshot"
	body := deviceConfigSnapshotUploadBodyForTest(t, fixture, "nonce-upload")
	headers := signedDeviceUploadHeadersForTest(t, fixture, endpoint, body, now)
	if rec := serveDeviceUploadForTest(router, endpoint, headers, bytes.NewReader(body)); rec.Code != http.StatusOK {
		t.Fatalf("upload=%d %s", rec.Code, rec.Body.String())
	}
	reader := &deviceUploadReadTracker{body: bytes.NewReader(body)}
	if rec := serveDeviceUploadForTest(router, endpoint, headers, reader); rec.Code != http.StatusConflict || reader.reads != 0 {
		t.Fatalf("same upload again=%d reads=%d want 409 without reading the body", rec.Code, reader.reads)
	}
	if rec := serveDeviceUploadForTest(router, endpoint, nil, bytes.NewReader(body)); rec.Code != http.StatusConflict {
		t.Fatalf("same body without the headers=%d want 409", rec.Code)
	}
}

func TestAcceptedDeviceSignaturesAreRemovedAfterTheirTime(t *testing.T) {
	newDeviceUploadSignatureTestRouter(t, false)
	ctx := context.Background()
	now := time.Now().UTC()
	accept := func(nonce string, signed, at time.Time) error {
		return AcceptDeviceSignature(ctx, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: "upload-device-1", KeyID: "default", Nonce: nonce, Timestamp: signed.Format(time.RFC3339Nano)}, at)
	}
	if err := accept("a", now, now); err != nil {
		t.Fatal(err)
	}
	// It stays for as long as its timestamp would be accepted.
	if err := accept("a", now, now.Add(enrollmentFreshness)); err != ErrDeviceRequestReplay {
		t.Fatalf("at the end of the window: %v", err)
	}
	if err := accept("b", now.Add(2*enrollmentFreshness), now.Add(2*enrollmentFreshness)); err != nil {
		t.Fatal(err)
	}
	if n := countRowsForTest(t, `SELECT COUNT(*) FROM remote_ssh_accepted_nonces`); n != 1 {
		t.Fatalf("stored signatures=%d want 1", n)
	}
}

func TestCenterRequiresSignedUploadHeadersByDefault(t *testing.T) {
	cfg, err := RuntimeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []bool{true, false} {
		t.Setenv(RequireSignedDeviceUploadHeadersEnv, "")
		if !required {
			t.Setenv(RequireSignedDeviceUploadHeadersEnv, "false")
			if cfg, err = RuntimeConfigFromEnv(); err != nil {
				t.Fatal(err)
			}
		}
		_, fixture, _ := newDeviceUploadSignatureTestRouter(t, false)
		engine, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := http.StatusOK
		if required {
			want = http.StatusUnauthorized
		}
		rec := serveDeviceUploadForTest(engine, "/v1/device-config-snapshot", nil, bytes.NewReader(deviceConfigSnapshotUploadBodyForTest(t, fixture, "nonce-default")))
		if rec.Code != want {
			t.Fatalf("required=%v: upload without signed headers=%d want %d body=%s", required, rec.Code, want, rec.Body.String())
		}
		if required && !strings.Contains(rec.Body.String(), "header") {
			t.Fatalf("the answer does not name the headers: %s", rec.Body.String())
		}
	}
}
