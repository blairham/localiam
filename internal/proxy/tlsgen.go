// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// selfSignedTLS generates an in-memory certificate for the proxy.
//
// A client uses sslmode=require, which encrypts but does not verify, so no
// CA distribution is needed. Anything stricter would mean shipping a private CA
// into every pod's trust store — the cost a credential server would otherwise pay and
// declined for the same reason.
func selfSignedTLS(host string) (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("proxy: generating key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("proxy: generating serial: %w", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host, "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("proxy: creating certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, nil
}

// SelfSignedTLSForTest exposes the in-memory certificate generator to tests in
// other packages. Production callers get one implicitly from NewPostgres or
// NewKafka when they pass no TLS config.
func SelfSignedTLSForTest(host string) (*tls.Config, error) { return selfSignedTLS(host) }

// CABundle is a generated certificate authority and the server keypair it
// signed, as PEM.
type CABundle struct {
	CAPEM   []byte
	CertPEM []byte
	KeyPEM  []byte
}

// GenerateCA creates a CA and a server certificate for hosts, signed by it.
//
// A CA rather than a bare self-signed certificate because franz-go verifies
// against the system pool: the cluster mounts CAPEM and sets SSL_CERT_FILE, which
// Go's x509 honors, so no image rebuild is needed to trust the proxy.
func GenerateCA(hosts []string) (CABundle, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: generating ca key: %w", err)
	}
	caTmpl, err := certTemplate("localiam CA", nil)
	if err != nil {
		return CABundle{}, err
	}
	caTmpl.IsCA = true
	caTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: creating ca: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: parsing ca: %w", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: generating server key: %w", err)
	}
	srvTmpl, err := certTemplate(hosts[0], hosts)
	if err != nil {
		return CABundle{}, err
	}
	srvTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: creating server certificate: %w", err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		return CABundle{}, fmt.Errorf("proxy: marshaling server key: %w", err)
	}

	return CABundle{
		CAPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}),
	}, nil
}

func certTemplate(cn string, dnsNames []string) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("proxy: generating serial: %w", err)
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}, nil
}
