// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// TestMySQLAgainstARealServer drives a real MySQL through the proxy: that a
// login claiming a plugin no account uses is answered as the fake backend
// answers it, that AWS's own statements create an account the proxy logs in as
// with its grants and no others, and real result sets, which is where a
// capability mismatch between the two spliced sessions would show.
//
// It runs only when LOCALIAM_MYSQL_E2E_SOCKET names a server's socket, and it
// must run as the OS user that server calls mysql, so in a container beside it:
//
//	docker run -d --rm --name localiam-mysql-e2e -v localiam-mysql-e2e:/var/run/mysqld \
//	    -e MYSQL_ROOT_PASSWORD=root mysql:8.4 \
//	    --plugin-load-add=auth_socket.so --port=3307 --bind-address=127.0.0.1
//	CGO_ENABLED=0 GOOS=linux go test -c -o dist/proxy.test ./internal/proxy/
//	docker run --rm --user 999:999 --network container:localiam-mysql-e2e \
//	    -v localiam-mysql-e2e:/var/run/mysqld -v "$PWD/dist:/dist" \
//	    -e LOCALIAM_MYSQL_E2E_SOCKET=/var/run/mysqld/mysqld.sock \
//	    --entrypoint /dist/proxy.test mysql:8.4 -test.run RealServer -test.v
//	docker rm -f localiam-mysql-e2e && docker volume rm localiam-mysql-e2e
func TestMySQLAgainstARealServer(t *testing.T) {
	t.Parallel()
	socket := os.Getenv("LOCALIAM_MYSQL_E2E_SOCKET")
	if socket == "" {
		t.Skip("LOCALIAM_MYSQL_E2E_SOCKET is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	addr := myProxyIn(t, "127.0.0.1:3307", socket, myHarnessOpts{})

	open := func(user, password, database string, token bool) *sql.DB {
		cfg := mysql.NewConfig()
		cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = user, password, "tcp", addr, database
		cfg.AllowCleartextPasswords = token
		cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the IAM client posture under test
		conn, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		db := sql.OpenDB(conn)
		t.Cleanup(func() { _ = db.Close() })
		db.SetMaxIdleConns(0) // so each use dials a new connection
		return db
	}
	tokenFor := func(user string) string { return myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), user) }

	// The master user, with a password, over caching_sha2_password: full
	// authentication first, its cached fast path on the next connection.
	root := open("root", "root", "", false)
	for _, stmt := range []string{
		"DROP USER IF EXISTS " + myDBUser + ", pw_user",
		"CREATE DATABASE IF NOT EXISTS " + myDB,
		"CREATE USER " + myDBUser + " IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
		"GRANT SELECT ON " + myDB + ".* TO " + myDBUser,
		"CREATE USER pw_user IDENTIFIED BY 'pw'",
	} {
		if _, err := root.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := open("pw_user", "pw", "", false).PingContext(ctx); err != nil {
		t.Errorf("another account's password: %v", err)
	}
	wantAccessDenied(t, open("pw_user", "wrong", "", false).PingContext(ctx))

	jane := open(myDBUser, tokenFor(myDBUser), myDB, true)
	var user, database string
	if err := jane.QueryRowContext(ctx, "SELECT CURRENT_USER(), DATABASE()").Scan(&user, &database); err != nil {
		t.Fatalf("a token login: %v", err)
	}
	if user != myDBUser+"@%" || database != myDB {
		t.Errorf("CURRENT_USER()=%q DATABASE()=%q", user, database)
	}
	if n, err := countRows(ctx, jane); err != nil || n != 3 {
		t.Errorf("got %d rows, err %v", n, err)
	}
	if _, err := jane.ExecContext(ctx, "CREATE TABLE t (a INT)"); err == nil ||
		!strings.Contains(err.Error(), "1142") {
		t.Errorf("a CREATE TABLE she was not granted: %v, want 1142", err)
	}

	wantAccessDenied(t, open("never_created", tokenFor("never_created"), "", true).PingContext(ctx))
	wantAccessDenied(t, open(myDBUser, "", "", true).PingContext(ctx))
	stale := func() time.Time { return time.Now().UTC().Add(16 * time.Minute) }
	staleAddr := myProxyIn(t, "127.0.0.1:3307", socket, myHarnessOpts{now: stale})
	wantAccessDenied(t, myConnect(staleAddr, tokenFor(myDBUser), true))
}

func countRows(ctx context.Context, db *sql.DB) (int, error) {
	rows, err := db.QueryContext(ctx, "SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3")
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}
