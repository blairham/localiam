// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/blairham/localiam/internal/proxy"
)

// writeBundle issues a certificate for myHost from a new CA and writes the
// keypair into dir, as a renewal of a mounted Secret does.
func writeBundle(t *testing.T, dir string) proxy.CABundle {
	t.Helper()
	b, err := proxy.GenerateCA([]string{myHost})
	if err != nil {
		t.Fatal(err)
	}
	for name, pem := range map[string][]byte{"tls.crt": b.CertPEM, "tls.key": b.KeyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), pem, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// connectVerifying logs in as ssl-mode=VERIFY_IDENTITY does: the certificate
// must chain to ca and name host.
func connectVerifying(t *testing.T, addr string, ca []byte, host string) error {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("no CA in the PEM")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr, cfg.DBName = myDBUser, "tcp", addr, myDB
	cfg.Passwd = myToken(t, fmt.Sprintf("%s:%d", myHost, myPort), myDBUser)
	cfg.AllowCleartextPasswords = true
	cfg.TLS = &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return db.PingContext(ctx)
}

// TestMySQLServesTheCertificateOnDisk: a client that verifies the server gets
// in with the issuing CA and the endpoint's name, and with neither another CA
// nor another name.
func TestMySQLServesTheCertificateOnDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	b := writeBundle(t, dir)
	cfg, err := proxy.TLSFromFiles(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword, tls: cfg})

	if err = connectVerifying(t, addr, b.CAPEM, myHost); err != nil {
		t.Fatalf("a verifying client: %v", err)
	}
	if err = connectVerifying(t, addr, b.CAPEM, "other."+myHost); err == nil {
		t.Error("a client verifying another name connected")
	}
	other, err := proxy.GenerateCA([]string{myHost})
	if err != nil {
		t.Fatal(err)
	}
	if err = connectVerifying(t, addr, other.CAPEM, myHost); err == nil {
		t.Error("a client trusting another CA connected")
	}
}

// TestMySQLTakesUpARenewedCertificate: the next client gets the renewed
// certificate, with the proxy and its listener left alone; a half-written
// pair leaves the last usable one in service.
func TestMySQLTakesUpARenewedCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first := writeBundle(t, dir)
	cfg, err := proxy.TLSFromFiles(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := myHarness(t, myHarnessOpts{backendPass: myStorePassword, tls: cfg})
	if err = connectVerifying(t, addr, first.CAPEM, myHost); err != nil {
		t.Fatalf("before the renewal: %v", err)
	}

	renewed := writeBundle(t, dir)
	if err = connectVerifying(t, addr, renewed.CAPEM, myHost); err != nil {
		t.Fatalf("after the renewal: %v", err)
	}
	if err = connectVerifying(t, addr, first.CAPEM, myHost); err == nil {
		t.Error("the certificate from before the renewal is still served")
	}

	// The new certificate with the old key: caught mid-renewal.
	third, err := proxy.GenerateCA([]string{myHost})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "tls.crt"), third.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = connectVerifying(t, addr, renewed.CAPEM, myHost); err != nil {
		t.Errorf("a half-written renewal refused a client: %v", err)
	}
}

func TestTLSFromFilesNeedsAUsablePair(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeBundle(t, dir)
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for name, pair := range map[string][2]string{
		"no key":         {crt, ""},
		"no certificate": {"", key},
		"missing file":   {filepath.Join(dir, "absent"), key},
		"not a keypair":  {key, crt},
	} {
		if _, err := proxy.TLSFromFiles(pair[0], pair[1], nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
