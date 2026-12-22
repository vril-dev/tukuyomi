package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestWorkerReadyNotifierWritesSingleMessage(t *testing.T) {
	t.Parallel()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer reader.Close()

	notifier := &workerReadyNotifier{file: writer}
	msg := workerReadyMessage{
		Protocol:   workerReadinessProtocol,
		PID:        123,
		GoVersion:  "go-test",
		ReadyAt:    "2026-04-29T00:00:00Z",
		ListenAddr: ":9090",
	}
	notifier.once.Do(func() {
		if err := json.NewEncoder(notifier.file).Encode(msg); err != nil {
			notifier.err = err
		}
		if err := notifier.file.Close(); err != nil && notifier.err == nil {
			notifier.err = err
		}
	})
	if notifier.err != nil {
		t.Fatalf("notify: %v", notifier.err)
	}

	var got workerReadyMessage
	if err := json.NewDecoder(reader).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Protocol != workerReadinessProtocol || got.PID != 123 || got.ListenAddr != ":9090" {
		t.Fatalf("unexpected message: %#v", got)
	}
}

func TestNewWorkerReadinessFromEnvRejectsInvalidFD(t *testing.T) {
	t.Setenv(workerReadyFDEnv, "2")
	_, err := newWorkerReadinessFromEnv()
	if err == nil || !strings.Contains(err.Error(), "must be >= 3") {
		t.Fatalf("err=%v want fd boundary error", err)
	}
}

func TestValidateWorkerReadyMessage(t *testing.T) {
	t.Parallel()

	msg := workerReadyMessage{
		Protocol:   workerReadinessProtocol,
		PID:        42,
		GoVersion:  "go-test",
		ListenAddr: ":9090",
	}
	if err := validateWorkerReadyMessage(msg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	msg.Protocol = "other"
	if err := validateWorkerReadyMessage(msg); err == nil {
		t.Fatal("expected protocol error")
	}
}

// The ready message is read by a supervisor of another version after a release
// activation or a rollback, so the new field has to stay optional in both
// directions.
func TestWorkerReadyMessageGracefulShutdownTimeIsOptional(t *testing.T) {
	t.Parallel()

	const withoutField = `{"protocol":"tukuyomi.worker.ready.v1","pid":42,"version":"v1.7.3","go_version":"go-test","ready_at":"2026-12-19T00:00:00Z","listen_addr":":9090","tls_enabled":false,"http3_enabled":false}`
	var older workerReadyMessage
	if err := json.Unmarshal([]byte(withoutField), &older); err != nil {
		t.Fatalf("decode a message without the field: %v", err)
	}
	if err := validateWorkerReadyMessage(older); err != nil {
		t.Fatalf("validate a message without the field: %v", err)
	}
	if older.GracefulShutdownSec != 0 {
		t.Fatalf("graceful_shutdown_timeout_sec=%d want 0 when the worker does not report it", older.GracefulShutdownSec)
	}

	raw, err := json.Marshal(workerReadyMessage{Protocol: workerReadinessProtocol, PID: 42, GoVersion: "go-test", ListenAddr: ":9090", GracefulShutdownSec: 45})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(raw), `"graceful_shutdown_timeout_sec":45`) {
		t.Fatalf("message=%s does not carry graceful_shutdown_timeout_sec", raw)
	}
	// What a supervisor of the previous release does: decode into its own struct,
	// which has no such field, and accept the message.
	var previousSupervisor struct {
		Protocol   string `json:"protocol"`
		PID        int    `json:"pid"`
		GoVersion  string `json:"go_version"`
		ListenAddr string `json:"listen_addr"`
	}
	if err := json.NewDecoder(strings.NewReader(string(raw))).Decode(&previousSupervisor); err != nil {
		t.Fatalf("a reader that does not know the field must still decode the message: %v", err)
	}
	if previousSupervisor.Protocol != workerReadinessProtocol || previousSupervisor.PID != 42 {
		t.Fatalf("unexpected message: %#v", previousSupervisor)
	}
}

// A reported value that is not a whole number of seconds in range makes the
// message unreadable, so a bad worker is refused instead of being given a
// wrapped-around wait. A negative number is readable and counts as not reported.
func TestWaitForWorkerReadyGracefulShutdownTimeValues(t *testing.T) {
	t.Parallel()

	const head = `{"protocol":"tukuyomi.worker.ready.v1","pid":42,"go_version":"go-test","listen_addr":":9090","graceful_shutdown_timeout_sec":`
	for _, tc := range []struct {
		name  string
		value string
		want  int
		bad   bool
	}{
		{"whole seconds", "45", 45, false},
		{"zero", "0", 0, false},
		{"negative", "-5", -5, false},
		{"largest int64", "9223372036854775807", 9223372036854775807, false},
		{"one past int64", "9223372036854775808", 0, true},
		{"fraction", "1.5", 0, true},
		{"string", `"30"`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			waitCh := make(chan error)
			got, err := waitForWorkerReady(context.Background(), strings.NewReader(head+tc.value+"}\n"), waitCh)
			if tc.bad {
				if err == nil {
					t.Fatalf("expected the message to be refused, got %#v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("waitForWorkerReady: %v", err)
			}
			if got.GracefulShutdownSec != tc.want {
				t.Fatalf("graceful_shutdown_timeout_sec=%d want %d", got.GracefulShutdownSec, tc.want)
			}
		})
	}
}
