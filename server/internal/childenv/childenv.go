// Package childenv builds the environment of the programs that the Gateway
// runs for the operator. The Gateway gets settings and secrets from its own
// environment, such as the DB password and the first administrator's password,
// which these programs have no use for.
package childenv

import (
	"os"
	"strings"

	"tukuyomi/internal/config"
)

// s3StorageBackend is the persistent storage that reads its credentials from
// AWS_* variables.
const s3StorageBackend = "s3"

// ForApp returns the environment that a Runtime App inherits: the one of the
// Gateway without the variables that belong to the Gateway. The env setting of
// the app can still define any of them.
func ForApp() []string {
	return filter(os.Environ(), func(name string) bool {
		if strings.HasPrefix(name, "AWS_") {
			return config.PersistentStorageBackend == s3StorageBackend
		}
		return strings.HasPrefix(name, "WAF_") || gatewayOnly(name)
	})
}

// ForTask returns the environment that a scheduled task inherits. A task can
// run commands of tukuyomi, such as the log archive, which find their config,
// DB and storage in the environment.
func ForTask() []string {
	return filter(os.Environ(), func(name string) bool {
		return strings.HasPrefix(name, "WAF_SECURITY_AUDIT_") || gatewayOnly(name)
	})
}

// gatewayOnly reports a variable for the server process alone. LISTEN_* and
// NOTIFY_SOCKET come from systemd.
func gatewayOnly(name string) bool {
	switch name {
	case "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PID", "NOTIFY_SOCKET":
		return true
	}
	return strings.HasPrefix(name, "TUKUYOMI_")
}

func filter(env []string, drop func(name string) bool) []string {
	out := make([]string, 0, len(env))
	for _, item := range env {
		if name, _, _ := strings.Cut(item, "="); !drop(name) {
			out = append(out, item)
		}
	}
	return out
}
