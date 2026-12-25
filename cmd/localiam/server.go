// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kindstack-io/localiam/internal/proxy"
	"github.com/kindstack-io/localiam/internal/server"
	"github.com/kindstack-io/localiam/internal/shell"
	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// localVerifier is what the proxies `localiam server` hosts in-process verify
// through. The server and those proxies share an address space, so there is no
// HTTP hop — but every call still goes through the server's Verify methods,
// the same path the HTTP API takes, so the service's connect policy applies no
// matter where a proxy runs. (It once called the verifier directly and skipped
// policy entirely; TestServerHostedProxiesApplyPolicy pins that shut.)
type localVerifier struct {
	srv *server.Server
}

func (v localVerifier) VerifyRDS(
	ctx context.Context, token, host string, port int, dbUser string,
) (proxy.Identity, error) {
	res, err := v.srv.VerifyRDS(ctx, token, host, port, dbUser)
	if err != nil {
		return proxy.Identity{}, err
	}
	return identityOf(res), nil
}

func (v localVerifier) VerifyMSK(
	ctx context.Context, mechanism string, payload []byte, signedHost string,
) (proxy.Identity, error) {
	res, err := v.srv.VerifyMSK(ctx, mechanism, payload, signedHost)
	if err != nil {
		return proxy.Identity{}, err
	}
	return identityOf(res), nil
}

func (v localVerifier) VerifyElastiCache(
	ctx context.Context, token, group, user string,
) (proxy.Identity, error) {
	res, err := v.srv.VerifyElastiCache(ctx, token, group, user)
	if err != nil {
		return proxy.Identity{}, err
	}
	return identityOf(res), nil
}

// AuthorizeKafka answers the Kafka proxy's per-operation questions through
// the server's own Authorize — the path POST /v1/authorize takes.
func (v localVerifier) AuthorizeKafka(ctx context.Context, service, action, resource string) (bool, error) {
	allowed, _, err := v.srv.Authorize(ctx, service, action, resource)
	return allowed, err
}

func identityOf(res verify.Result) proxy.Identity {
	return proxy.Identity{
		Service:     res.Service,
		Principal:   res.Principal,
		AccessKeyID: res.AccessKeyID,
		ExpiresAt:   res.ExpiresAt,
	}
}

// serverFlags is everything `localiam server` is configured with.
type serverFlags struct {
	redisBackend string
	listen       string
	pgBackend    string
	specs        string
	token        string
	principals   string
	redisListen  string
	region       string
	pgListen     string
	redisGroup   string
	kafkaCert    string
	pgHost       string
	kafkaKey     string
	kafkaListen  string
	kafkaBackend string
	stsListen    string
	sessionKey   string
	sessionIss   string
	trust        string
	pgPort       int
	reload       time.Duration
}

func parseServerFlags(args []string) (serverFlags, error) {
	var f serverFlags
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	fs.StringVar(&f.listen, "listen", ":8080", "address to serve the verification API on")
	fs.StringVar(&f.region, "region", "us-east-1", "AWS region the tokens are scoped to")
	fs.StringVar(&f.specs, "specs", "",
		"directory of service spec *.yaml files to enforce; empty means authenticate only, never authorize")
	fs.StringVar(
		&f.token,
		"token",
		"",
		"bearer token agents must present to register (required)",
	)
	fs.StringVar(&f.principals, "principals", "",
		"JSON file of bootstrap principals to preload (see verify.LoadStore)")

	fs.StringVar(&f.sessionKey, "session-key-file", "",
		"file holding a base64 signing key: credentials whose session token it signed verify without being "+
			"registered (SeaweedFS's stateless STS session format; see verify.SessionKey)")
	fs.StringVar(&f.sessionIss, "session-issuer", "",
		"the issuer a session token must name (required with -session-key-file)")

	fs.StringVar(&f.trust, "trust-file", "",
		"YAML file naming, per role ARN, the principals that may sts:AssumeRole it and the OIDC subjects "+
			"that may sts:AssumeRoleWithWebIdentity it (see sts.Trust); without it no role may be assumed")

	fs.DurationVar(&f.reload, "reload-interval", 0,
		"re-read -principals, -specs, -session-key-file and -trust-file this often and take up a change "+
			"without a restart; "+
			"GET /v1/config answers the SHA-256 of each file held (0 reads them once, at start)")

	fs.StringVar(&f.stsListen, "sts-listen", "",
		"also serve the STS Query API (GetCallerIdentity, GetAccessKeyInfo, AssumeRole, GetSessionToken, "+
			"AssumeRoleWithWebIdentity) over the principals "+
			"on this address, "+
			"e.g. :8081 (empty disables it)")

	fs.StringVar(&f.redisListen, "redis-proxy-listen", "",
		"also run the Redis IAM proxy on this address, e.g. :6379 (empty disables it)")
	fs.StringVar(&f.redisBackend, "redis-backend", "",
		"the real Redis the proxy fronts, e.g. redis.redis.svc.cluster.local:6379")
	fs.StringVar(&f.redisGroup, "redis-replication-group", "",
		"ElastiCache replication group id the token must be signed against")

	fs.StringVar(&f.pgListen, "pg-proxy-listen", "",
		"also run the Postgres IAM proxy on this address, e.g. :5432 (empty disables it)")
	fs.StringVar(&f.pgBackend, "pg-backend", envOr("LOCALIAM_PG_BACKEND", ""),
		"the real Postgres the proxy fronts (env: LOCALIAM_PG_BACKEND)")
	// The RDS token is signed against the host:port the WORKLOAD was configured
	// with — which in a cluster is a templated FQDN, so it can only arrive through
	// the environment.
	fs.StringVar(&f.pgHost, "pg-host", envOr("LOCALIAM_PG_HOST", "postgres"),
		"hostname the RDS token is signed against (env: LOCALIAM_PG_HOST)")
	fs.IntVar(&f.pgPort, "pg-port", envOrInt("LOCALIAM_PG_PORT", 5432),
		"port the RDS token is signed against (env: LOCALIAM_PG_PORT)")

	fs.StringVar(&f.kafkaListen, "kafka-proxy-listen", "",
		"also run the Kafka IAM proxy on this address, e.g. :9094 (empty disables it)")
	fs.StringVar(&f.kafkaBackend, "kafka-backend", envOr("LOCALIAM_KAFKA_BACKEND", ""),
		"the real broker's PLAINTEXT listener (env: LOCALIAM_KAFKA_BACKEND)")
	fs.StringVar(&f.kafkaCert, "kafka-tls-cert", "", "PEM certificate presented to Kafka clients")
	fs.StringVar(&f.kafkaKey, "kafka-tls-key", "", "PEM private key for -kafka-tls-cert")

	return f, fs.Parse(args)
}

func runServer(args []string) error {
	f, err := parseServerFlags(args)
	if err != nil {
		return err
	}

	// A nil spec map means "authenticate only"; an EMPTY one would deny every
	// service. The distinction is load-bearing in server.New, so configFiles.parse
	// keeps it: no -specs is nil, an empty directory is an empty map.
	//
	// Bootstrap principals exist for one reason: a pod's INIT containers run to
	// completion BEFORE any regular container starts, so a credential agent that
	// is a sidecar is not listening yet when an init step needs AWS credentials.
	// A schema migration is exactly that shape. A long-lived static key the init
	// step carries in its env covers the gap; the workload itself still goes
	// through the full Pod Identity path.
	//
	// The proper fix is a NATIVE sidecar (an initContainer with
	// restartPolicy: Always, Kubernetes 1.29+), which starts before other init
	// containers and keeps running. That is a change to how the cluster renders its
	// pods, not one this repo can make.
	files := configFiles{
		principals: f.principals, specs: f.specs, sessionKey: f.sessionKey, issuer: f.sessionIss, trust: f.trust,
	}
	snap, cfg, err := (&reloader{files: files}).load()
	if err != nil {
		return err
	}
	if cfg.specs == nil {
		slog.Warn("localiam: no service specs loaded — every authenticated identity is permitted")
	} else {
		slog.Info("localiam: loaded service policies", "count", len(cfg.specs), "dir", f.specs)
	}
	store := verify.NewStore()
	if f.principals != "" {
		slog.Info("localiam: preloaded bootstrap principals", "count", len(cfg.principals))
	}
	if f.sessionKey != "" {
		slog.Info("localiam: verifying session tokens", "issuer", f.sessionIss)
	}

	if f.token == "" {
		return errors.New(
			"server: -token is required (the Helm chart generates one; on a laptop any value works, e.g. -token dev)",
		)
	}

	srv, err := server.New(
		server.Options{Store: store, Specs: cfg.specs, Token: f.token, Region: f.region},
	)
	if err != nil {
		return err
	}
	stsHandler := sts.New(store)
	rl := &reloader{files: files, store: store, srv: srv, sts: stsHandler, now: time.Now}
	rl.apply(snap, cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if f.reload > 0 {
		slog.Info("localiam: reloading the configuration files", "every", f.reload)
		go rl.run(ctx, f.reload)
	}

	// One slot per goroutine that can send, so none blocks after the first error.
	errCh := make(chan error, 5)
	if err := startProxies(ctx, f, localVerifier{srv: srv}, errCh); err != nil {
		return err
	}

	if f.stsListen != "" {
		// The STS stand-in reads the same store the verifiers do, so a key
		// registered or preloaded here answers GetCallerIdentity too.
		slog.Info("localiam: sts listening", "addr", f.stsListen)
		go func() { errCh <- serveCtx(ctx, f.stsListen, stsHandler) }()
	}

	slog.Info("localiam server listening", "addr", f.listen, "region", f.region)
	go func() { errCh <- serveCtx(ctx, f.listen, withShell(srv.Handler())) }()

	return <-errCh
}

// startProxies starts each auth-terminating proxy the server was asked to host
// alongside the credential store, sharing its in-process verifier.
func startProxies(ctx context.Context, f serverFlags, v localVerifier, errCh chan<- error) error {
	if f.pgListen != "" {
		pp, err := proxy.NewPostgres(proxy.PostgresOptions{
			Verify: v, Listen: f.pgListen, Backend: f.pgBackend, Host: f.pgHost, Port: f.pgPort,
		})
		if err != nil {
			return err
		}
		go func() { errCh <- pp.ListenAndServe(ctx) }()
	}

	if f.kafkaListen != "" {
		kp, err := newKafkaProxy(v, f.kafkaListen, f.kafkaBackend, "", f.kafkaCert, f.kafkaKey, "")
		if err != nil {
			return err
		}
		go func() { errCh <- kp.ListenAndServe(ctx) }()
	}

	if f.redisListen != "" {
		rp, err := proxy.NewRedis(proxy.RedisOptions{
			Verify: v, Listen: f.redisListen, Backend: f.redisBackend, ReplicationGroupID: f.redisGroup,
		})
		if err != nil {
			return err
		}
		go func() { errCh <- rp.ListenAndServe(ctx) }()
	}
	return nil
}

// withShell mounts the gated shell beside the API. It mounts only when
// LOCALIAM_SHELL_TOKEN is set, so a deployment that has not been given the
// token answers 404 and "is it on here" is a question you can ask the pod
// rather than its manifest. The image is distroless; this and /bin/sh are how
// you read /proc in it. See internal/shell/README.md.
func withShell(api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", api)
	if shell.Register(mux, shell.Config{
		Token:   os.Getenv("LOCALIAM_SHELL_TOKEN"),
		Session: os.Getenv("HOSTNAME"),
	}) {
		slog.Info("localiam: shell mounted", "path", shell.Path)
	}
	return mux
}
