package childenv

import (
	"strings"
	"testing"

	"tukuyomi/internal/config"
)

func TestChildrenDoNotInheritGatewayVariables(t *testing.T) {
	names := []string{
		"TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD", "TUKUYOMI_WORKER_READY_FD", "LISTEN_FDS", "NOTIFY_SOCKET",
		"WAF_SECURITY_AUDIT_HMAC_KEY", "WAF_CONFIG_FILE", "WAF_STORAGE_DB_DSN", "AWS_SECRET_ACCESS_KEY",
		"CHILDENV_TEST_OTHER", "PROXY_BIN",
	}
	for _, name := range names {
		t.Setenv(name, "value")
	}
	backend := config.PersistentStorageBackend
	t.Cleanup(func() { config.PersistentStorageBackend = backend })
	inherited := func(env []string) string {
		var out []string
		for _, name := range names {
			for _, item := range env {
				if item == name+"=value" {
					out = append(out, name)
				}
			}
		}
		return strings.Join(out, " ")
	}

	config.PersistentStorageBackend = "local"
	if got, want := inherited(ForApp()), "AWS_SECRET_ACCESS_KEY CHILDENV_TEST_OTHER PROXY_BIN"; got != want {
		t.Errorf("app: %s\nwant %s", got, want)
	}
	config.PersistentStorageBackend = "s3"
	if got, want := inherited(ForApp()), "CHILDENV_TEST_OTHER PROXY_BIN"; got != want {
		t.Errorf("app with S3 storage: %s\nwant %s", got, want)
	}
	if got, want := inherited(ForTask()), "WAF_CONFIG_FILE WAF_STORAGE_DB_DSN AWS_SECRET_ACCESS_KEY CHILDENV_TEST_OTHER PROXY_BIN"; got != want {
		t.Errorf("task: %s\nwant %s", got, want)
	}
}
