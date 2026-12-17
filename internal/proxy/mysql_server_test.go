// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// TestMySQLAgainstARealServer drives a real MySQL through the proxy. The fake
// backend above checks only mysql_native_password and answers only pings; a
// real 8.x server logs the proxy in with caching_sha2_password — full auth
// with the server's RSA key on the first connection, the cached fast path on
// the next — and returns real result sets, which is where a capability
// mismatch between the two spliced sessions would show.
//
// It needs a server, so it runs only when LOCALIAM_MYSQL_E2E_ADDR names one:
//
//	docker run -d --rm --name localiam-mysql-e2e -p 127.0.0.1:3307:3306 \
//	    -e MYSQL_ROOT_PASSWORD=root -e MYSQL_DATABASE=orders \
//	    -e MYSQL_USER=orders_app -e MYSQL_PASSWORD=store-secret mysql:8.4
//	LOCALIAM_MYSQL_E2E_ADDR=127.0.0.1:3307 go test -run RealServer ./internal/proxy/
//	docker rm -f localiam-mysql-e2e
func TestMySQLAgainstARealServer(t *testing.T) {
	t.Parallel()
	backend := os.Getenv("LOCALIAM_MYSQL_E2E_ADDR")
	if backend == "" {
		t.Skip("LOCALIAM_MYSQL_E2E_ADDR is not set")
	}
	addr := myProxyIn(t, backend, myHarnessOpts{backendPass: myStorePassword})
	tok := myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)

	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = myDBUser, tok, "tcp", addr, myDB
	cfg.AllowCleartextPasswords = true
	cfg.TLS = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the IAM client posture under test
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatalf("connector: %v", err)
	}
	db := sql.OpenDB(conn)
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxIdleConns(0) // so each iteration below dials a new connection

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Two separate connections: the first is caching_sha2_password's full
	// auth (cold cache), the second its fast path.
	for i := range 2 {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		var user, database string
		row := c.QueryRowContext(ctx, "SELECT CURRENT_USER(), DATABASE()")
		if err = row.Scan(&user, &database); err != nil {
			t.Fatalf("connection %d: query: %v", i, err)
		}
		if user != myDBUser+"@%" || database != myDB {
			t.Errorf("connection %d: CURRENT_USER()=%q DATABASE()=%q", i, user, database)
		}
		// A multi-row result set: its terminator is where DEPRECATE_EOF would
		// disagree between the legs.
		if n, cerr := countRows(ctx, c); cerr != nil || n != 3 {
			t.Errorf("connection %d: got %d rows, err %v", i, n, cerr)
		}
		_ = c.Close()
	}

	stale := func() time.Time { return time.Now().UTC().Add(16 * time.Minute) }
	staleAddr := myProxyIn(t, backend, myHarnessOpts{backendPass: myStorePassword, now: stale})
	wantAccessDenied(t, myConnect(staleAddr, tok, true))
}

func countRows(ctx context.Context, c *sql.Conn) (int, error) {
	rows, err := c.QueryContext(ctx, "SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3")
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
