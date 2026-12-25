// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/kindstack-io/localiam/internal/client"
	"github.com/kindstack-io/localiam/internal/proxy"
)

// runProxy runs auth terminators as a SIDECAR IN THE STORE'S OWN POD.
//
// 🚨 This is where a terminator belongs, and it is not where the credential
// agent belongs. Co-located with its store, the plaintext hop from proxy to
// backend is over loopback inside the pod — so the backend can bind 127.0.0.1
// and the proxy is the ONLY way in. Running the terminator as its own pod
// instead leaves the store reachable directly over the cluster network, which
// makes the proxy a convention rather than a gate.
//
// The credential agent is the opposite case: it belongs in the WORKLOAD's pod,
// because it stands in for the per-pod EKS Pod Identity agent and the AWS SDK
// refuses its endpoint anywhere but loopback.
//
// A proxy sidecar holds no secret keys. It asks the central server, which is
// the only component that can answer, because credentials are issued per pod
// and verified at the shared stores.
func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	var (
		verifyURL = fs.String("verify-url", envOr("LOCALIAM_VERIFY_URL", ""),
			"base URL of the central localiam server (env: LOCALIAM_VERIFY_URL)")

		pgListen  = fs.String("pg-listen", "", "serve the Postgres proxy here, e.g. :5432")
		pgBackend = fs.String("pg-backend", envOr("LOCALIAM_PG_BACKEND", "127.0.0.1:5433"),
			"the real Postgres's TCP address, when -pg-backend-socket is not set; a trust backend makes every user an IAM user")
		pgSocket = fs.String("pg-backend-socket", envOr("LOCALIAM_PG_BACKEND_SOCKET", ""),
			"the real Postgres's Unix socket file (.../.s.PGSQL.5432), shared with this container; "+
				"pg_hba.conf lets rds_iam members in over it by peer for this process's OS user, everyone else by password")
		pgCert = fs.String("pg-tls-cert", "",
			"PEM certificate presented to Postgres clients, re-read for renewals; empty generates a self-signed one")
		pgKey      = fs.String("pg-tls-key", "", "PEM private key for -pg-tls-cert")
		pgForceSSL = fs.Bool("pg-force-ssl", false,
			"refuse Postgres clients without TLS, as RDS's rds.force_ssl does")
		// The RDS token is signed against the host:port the WORKLOAD was
		// configured with — which in a cluster is a templated FQDN, so it can
		// only arrive through the environment.
		pgHost = fs.String("pg-host", envOr("LOCALIAM_PG_HOST", "postgres"),
			"hostname the RDS token is signed against (env: LOCALIAM_PG_HOST)")
		pgPort = fs.Int("pg-port", envOrInt("LOCALIAM_PG_PORT", 5432),
			"port the RDS token is signed against (env: LOCALIAM_PG_PORT)")

		myListen  = fs.String("mysql-listen", "", "serve the MySQL proxy here, e.g. :3306")
		myBackend = fs.String("mysql-backend", envOr("LOCALIAM_MYSQL_BACKEND", "127.0.0.1:3307"),
			"the real MySQL's TCP address, normally on loopback in this pod; clients without TLS are logged in through it")
		mySocket = fs.String("mysql-backend-socket",
			envOr("LOCALIAM_MYSQL_BACKEND_SOCKET", "/var/run/mysqld/mysqld.sock"),
			"the real MySQL's Unix socket, shared with this container; IAM users are logged in over it")
		myOSUser = fs.String("mysql-backend-os-user", envOr("LOCALIAM_MYSQL_BACKEND_OS_USER", "mysql"),
			"the OS user this process runs as, by its name where mysqld runs; IAM users are auth_socket accounts AS it")
		myBackendCA = fs.String("mysql-backend-ca", "",
			"PEM CA of mysqld's own certificate, for localhost; set, the socket carries TLS, as REQUIRE SSL needs")
		myHost = fs.String("mysql-host", envOr("LOCALIAM_MYSQL_HOST", "mysql"),
			"hostname the RDS token is signed against (env: LOCALIAM_MYSQL_HOST)")
		myPort = fs.Int("mysql-port", envOrInt("LOCALIAM_MYSQL_PORT", 3306),
			"port the RDS token is signed against (env: LOCALIAM_MYSQL_PORT)")
		myCert = fs.String("mysql-tls-cert", "",
			"PEM certificate presented to MySQL clients; empty generates a self-signed one")
		myKey = fs.String("mysql-tls-key", "", "PEM private key for -mysql-tls-cert")

		kafkaListen  = fs.String("kafka-listen", "", "serve the Kafka proxy here, e.g. :9094")
		kafkaBackend = fs.String("kafka-backend", envOr("LOCALIAM_KAFKA_BACKEND", "127.0.0.1:9095"),
			"the broker's PLAINTEXT listener, normally on loopback in this pod")
		kafkaBackendUser = fs.String(
			"kafka-backend-user",
			envOr("LOCALIAM_KAFKA_BACKEND_USER", ""),
			"log in to a SASL_PLAINTEXT -kafka-backend as this user (SASL/PLAIN, password from LOCALIAM_KAFKA_BACKEND_PASSWORD) once a client has authenticated; empty connects anonymously (env: LOCALIAM_KAFKA_BACKEND_USER)",
		)
		kafkaCert = fs.String("kafka-tls-cert", "", "PEM certificate presented to Kafka clients")
		kafkaKey  = fs.String("kafka-tls-key", "", "PEM private key for -kafka-tls-cert")
		// The hostname CLIENTS dial, which is what their MSK token is signed
		// against. Empty falls back to the AWS endpoint for the region.
		kafkaHost = fs.String(
			"kafka-host",
			envOr("LOCALIAM_KAFKA_HOST", ""),
			"broker hostname clients use and sign against, or a comma-separated list of every broker this proxy serves, checked against the name each client dialed (env: LOCALIAM_KAFKA_HOST)",
		)

		redisListen  = fs.String("redis-listen", "", "serve the Redis proxy here, e.g. :6379")
		redisBackend = fs.String("redis-backend", envOr("LOCALIAM_REDIS_BACKEND", "127.0.0.1:6380"),
			"the real Redis, normally on loopback in this pod")
		redisGroup = fs.String("redis-replication-group", "",
			"ElastiCache replication group id the token must be signed against")
		redisCert = fs.String("redis-tls-cert", "", "PEM certificate presented to Redis clients; empty serves plaintext")
		redisKey  = fs.String("redis-tls-key", "", "PEM private key for -redis-tls-cert")
		redisIAM  = fs.String("redis-iam-users", envOr("LOCALIAM_REDIS_IAM_USERS", ""),
			"comma-separated users that log in by IAM token; others go to the backend as they are "+
				"(empty: every login is IAM) (env: LOCALIAM_REDIS_IAM_USERS)")
		redisBackendPass = fs.String("redis-backend-password", envOr("LOCALIAM_REDIS_BACKEND_PASSWORD", ""),
			"the password the proxy logs a verified IAM user in to the backend with, as that user "+
				"(env: LOCALIAM_REDIS_BACKEND_PASSWORD, which keeps it out of the process list)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *verifyURL == "" {
		return errors.New("proxy: -verify-url is required")
	}
	if *pgListen == "" && *myListen == "" && *kafkaListen == "" && *redisListen == "" {
		return errors.New("proxy: name at least one of -pg-listen, -mysql-listen, -kafka-listen, -redis-listen")
	}

	v := client.New(*verifyURL)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 4)

	if *pgListen != "" {
		pgTLS, err := fileTLS(*pgCert, *pgKey)
		if err != nil {
			return err
		}
		pp, err := proxy.NewPostgres(proxy.PostgresOptions{
			TLS: pgTLS, Verify: v, Listen: *pgListen, Backend: *pgBackend, BackendSocket: *pgSocket,
			Host: *pgHost, Port: *pgPort, ForceSSL: *pgForceSSL,
		})
		if err != nil {
			return err
		}
		go func() { errCh <- pp.ListenAndServe(ctx) }()
	}

	if *myListen != "" {
		myTLS, err := fileTLS(*myCert, *myKey)
		if err != nil {
			return err
		}
		backendTLS, err := mysqlBackendTLS(*myBackendCA)
		if err != nil {
			return err
		}
		mp, err := proxy.NewMySQL(proxy.MySQLOptions{
			TLS:    myTLS,
			Verify: v, Listen: *myListen, Backend: *myBackend, Host: *myHost, Port: *myPort,
			BackendSocket: *mySocket, BackendOSUser: *myOSUser, BackendTLS: backendTLS,
		})
		if err != nil {
			return err
		}
		go func() { errCh <- mp.ListenAndServe(ctx) }()
	}

	if *kafkaListen != "" {
		kp, err := newKafkaProxy(v, *kafkaListen, *kafkaBackend, *kafkaHost, *kafkaCert, *kafkaKey, *kafkaBackendUser)
		if err != nil {
			return err
		}
		go func() { errCh <- kp.ListenAndServe(ctx) }()
	}

	if *redisListen != "" {
		redisTLS, err := redisServerTLS(*redisCert, *redisKey)
		if err != nil {
			return err
		}
		rp, err := proxy.NewRedis(proxy.RedisOptions{
			Verify: v, Listen: *redisListen, Backend: *redisBackend,
			ReplicationGroupID: *redisGroup,
			TLS:                redisTLS, IAMUsers: splitList(*redisIAM), BackendPassword: *redisBackendPass,
		})
		if err != nil {
			return err
		}
		go func() { errCh <- rp.ListenAndServe(ctx) }()
	}

	slog.Info("localiam proxy sidecar running", "verifier", *verifyURL,
		"postgres", *pgListen, "mysql", *myListen, "kafka", *kafkaListen, "redis", *redisListen)
	return <-errCh
}

// fileTLS is the certificate MySQL and Postgres clients are shown: the
// operator's, with its renewals, or nil for a self-signed one.
func fileTLS(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil //nolint:nilnil // nil is NewMySQL's "generate one"
	}
	return proxy.TLSFromFiles(certFile, keyFile, nil)
}

// mysqlBackendTLS verifies mysqld's own certificate against the CA in file. The
// name is localhost because the server is at the other end of a local socket.
func mysqlBackendTLS(file string) (*tls.Config, error) {
	if file == "" {
		return nil, nil //nolint:nilnil // nil is "no TLS over the socket"
	}
	pem, err := os.ReadFile(file) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("mysql backend ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("mysql backend ca: no certificate in %s", file)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: "localhost"}, nil
}

// kafkaGate is what the Kafka terminator needs from its verifier: authenticate
// the SASL token, then authorize each topic, group and transactional id.
type kafkaGate interface {
	proxy.KafkaVerifier
	proxy.KafkaAuthorizer
}

// newKafkaProxy builds the Kafka terminator, loading an operator-supplied
// keypair when one is named. Split out of runProxy purely for length.
func newKafkaProxy(
	v kafkaGate, listen, backend, host, certFile, keyFile, backendUser string,
) (*proxy.Kafka, error) {
	var login *proxy.BackendLogin
	if backendUser != "" {
		// The password only from the environment: a flag is in every ps listing.
		pw := os.Getenv("LOCALIAM_KAFKA_BACKEND_PASSWORD")
		if pw == "" {
			return nil, errors.New("proxy: -kafka-backend-user needs LOCALIAM_KAFKA_BACKEND_PASSWORD")
		}
		login = &proxy.BackendLogin{Username: backendUser, Password: pw}
	}
	// A list names every broker one proxy spec serves; the first is the
	// default, and the certificate's name when the proxy makes its own.
	hosts := splitList(host)
	first := ""
	if len(hosts) > 0 {
		first = hosts[0]
	}
	if len(hosts) < 2 {
		hosts = nil
	}
	var tlsCfg *tls.Config
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading kafka tls keypair: %w", err)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	return proxy.NewKafka(proxy.KafkaOptions{
		Verify: v, Authorize: v, Listen: listen, Backend: backend, TLS: tlsCfg, Host: first, Hosts: hosts,
		BackendLogin: login,
	})
}

// redisServerTLS is the certificate Redis clients are shown, or nil for
// plaintext. Unlike MySQL and Postgres there is no self-signed fallback: a
// Redis client asks for TLS by dialing it, so the proxy serves one or the other.
func redisServerTLS(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil //nolint:nilnil // nil is plaintext
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading redis tls keypair: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

// splitList is a comma-separated flag's entries, trimmed, without empties.
func splitList(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
