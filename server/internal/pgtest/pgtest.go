// Package pgtest lets database tests run on PostgreSQL or MySQL instead of
// SQLite.
package pgtest

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	gomysql "github.com/go-sql-driver/mysql"
)

// DSNEnv names the PostgreSQL server for the tests, as a postgres:// URL of a
// user that may create databases.
const DSNEnv = "WAF_TEST_PGSQL_DSN"

// MySQLDSNEnv names the MySQL server for the tests, as a DSN of a user that
// may create databases. DSNEnv wins when both are set.
const MySQLDSNEnv = "WAF_TEST_MYSQL_DSN"

// Enabled reports whether the tests run on PostgreSQL.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(DSNEnv)) != ""
}

// MySQLEnabled reports whether the tests run on MySQL.
func MySQLEnabled() bool {
	return !Enabled() && strings.TrimSpace(os.Getenv(MySQLDSNEnv)) != ""
}

// Store returns the driver and the DSN for a test's store: an empty
// PostgreSQL or MySQL database that is dropped after the test, or SQLite,
// which needs no DSN, when neither DSNEnv nor MySQLDSNEnv is set.
func Store(t testing.TB) (driver, dsn string) {
	t.Helper()
	if MySQLEnabled() {
		return mysqlStore(t)
	}
	if !Enabled() {
		return "sqlite", ""
	}
	base := strings.TrimSpace(os.Getenv(DSNEnv))
	target, err := url.Parse(base)
	if err != nil {
		t.Fatalf("%s: %v", DSNEnv, err)
	}
	name := fmt.Sprintf("tukuyomi_test_%d", time.Now().UnixNano())
	exec(t, "pgx", base, "CREATE DATABASE "+name)
	t.Cleanup(func() { exec(t, "pgx", base, "DROP DATABASE "+name+" WITH (FORCE)") })
	target.Path = "/" + name
	return "pgsql", target.String()
}

func mysqlStore(t testing.TB) (driver, dsn string) {
	t.Helper()
	base := strings.TrimSpace(os.Getenv(MySQLDSNEnv))
	target, err := gomysql.ParseDSN(base)
	if err != nil {
		t.Fatalf("%s: %v", MySQLDSNEnv, err)
	}
	name := fmt.Sprintf("tukuyomi_test_%d", time.Now().UnixNano())
	exec(t, "mysql", base, "CREATE DATABASE "+name+" CHARACTER SET utf8mb4")
	t.Cleanup(func() { exec(t, "mysql", base, "DROP DATABASE "+name) })
	target.DBName = name
	return "mysql", target.FormatDSN()
}

func exec(t testing.TB, driverName, dsn, statement string) {
	t.Helper()
	// The handler package, which opens the store, registers the drivers.
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}
