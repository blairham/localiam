// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
)

// certFile is a keypair on disk that its issuer renews in place, as
// cert-manager does in a mounted Secret. It is re-read at every handshake, so
// a renewal reaches the next client without a restart, which would take the
// store in the same pod down with it.
type certFile struct {
	log      *slog.Logger
	held     *tls.Certificate
	certPath string
	keyPath  string
	certPEM  []byte
	keyPEM   []byte
	mu       sync.Mutex
}

// TLSFromFiles serves the PEM keypair in certPath and keyPath, and its
// renewals. It fails when there is no usable pair to start with.
func TLSFromFiles(certPath, keyPath string, log *slog.Logger) (*tls.Config, error) {
	if certPath == "" || keyPath == "" {
		return nil, errors.New("proxy: a tls certificate needs its key, and the key its certificate")
	}
	if log == nil {
		log = slog.Default()
	}
	c := &certFile{certPath: certPath, keyPath: keyPath, log: log}
	if err := c.load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return c.current(), nil
		},
	}, nil
}

// current is the certificate on disk, or the last usable one: a pair caught
// half-written, or a file gone for a moment, must not refuse clients that the
// certificate still held would serve.
func (c *certFile) current() *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(); err != nil {
		c.log.Warn("localiam: keeping the tls certificate held", "error", err)
	}
	return c.held
}

func (c *certFile) load() error {
	certPEM, err := os.ReadFile(c.certPath)
	if err != nil {
		return fmt.Errorf("proxy: tls certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(c.keyPath)
	if err != nil {
		return fmt.Errorf("proxy: tls key: %w", err)
	}
	if c.held != nil && bytes.Equal(certPEM, c.certPEM) && bytes.Equal(keyPEM, c.keyPEM) {
		return nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("proxy: tls keypair %s: %w", c.certPath, err)
	}
	if c.held != nil {
		c.log.Info("localiam: took up a renewed tls certificate", "path", c.certPath)
	}
	c.held, c.certPEM, c.keyPEM = &cert, certPEM, keyPEM
	return nil
}
