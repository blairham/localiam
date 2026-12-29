# AGENTS.md — localiam

Guidance for AI coding agents (Claude Code, Cursor, Copilot, Codex, OpenCode, …) working in this repository. This is the **cross-tool single source of truth** — `CLAUDE.md` imports it, so keep durable project context here. The working agreements in `~/Developer/github.com/blairham/AGENTS.md` apply on top.

## Project Overview

**LocalIAM** (`localiam`) verifies the AWS SigV4-presigned tokens services present as data-plane credentials, so a local cluster can run Redis, Postgres, MySQL and Kafka with the **same IAM auth path AWS enforces** instead of plaintext.

- Module path: `github.com/blairham/localiam`
- Go 1.27
- Repo: `github.com/blairham/localiam` (public). **Shared baseline:** CI, release and the synced config files come from [blairham/.github](https://github.com/blairham/.github). `.github/workflows/ci.yml` calls its `go-ci.yml` (`CI / Pre-commit`, `CI / Detect changed files`, `CI / Build and test (ubuntu-latest)`, and `CI / Fuzz` on main and weekly) and `go-image.yml` (`Image / Build image`); the **Helm charts** job stays here, `needs: changes` (a `go-changes.yml` call at the same pin, so it need not wait for all of go-ci), its steps gated on that call's `charts` filter (`charts/` or `ci.yml` changed). Merging release-please's pull request runs `release.yml` (see **Releases** below), which calls `go-release.yml`: GoReleaser publishes the binaries and `ghcr.io/blairham/localiam`, signed and with provenance, with the tag's `CHANGELOG.md` section as the notes (the release fails without one; `gh workflow run release.yml -f dry-run=true` is a snapshot that publishes nothing). `.golangci.yml`, `.editorconfig`, `.pre-commit-config.yaml`, `.yamllint.yml`, `.gitleaks.toml`, `.github/dependabot.yml`, `.github/CODEOWNERS`, `scorecard.yml` and `codeql.yml` are rendered by `make sync REPO=localiam DIR=<checkout>` there: change them in blairham/.github (the gitleaks allowlist is its approved override in `overrides/localiam.yml`), not here, or the weekly drift check reports it.
- **Releases are release-please's.** Every pull request title is a Conventional Commit (`feat:` minor, `fix:` patch, `feat!:` breaking, a minor bump before 1.0; `docs:`/`ci:`/`build:`/`refactor:`/`test:`/`chore:`/`style:` for nothing a user can see). The required `PR title` check (`pr-title.yml`) fails anything else, and the squash-merged title is the changelog entry and the version bump. `release-please.yml` keeps one release PR open with the next version and its `CHANGELOG.md` section; **merging it is the release**: it tags and calls `release.yml`, which checks the tag against `.release-please-manifest.json`. Never tag by hand (a pushed tag releases nothing), and never edit the manifest or write a `CHANGELOG.md` section by hand. It runs on a GitHub App's token (`RELEASE_APP_CLIENT_ID` variable, `RELEASE_APP_PRIVATE_KEY` secret), since a PR opened with `GITHUB_TOKEN` never triggers the required checks. `workflow_dispatch` on `release.yml` redoes a release for an existing tag. Fixing a bad title after merge: CONTRIBUTING.md.
- **Consumed mostly as a CONTAINER.** Services run it as an agent sidecar, a proxy sidecar beside a store, and one central server, so for them the release that matters is the image. The exception is an S3 gateway that imports `verify` (S3 request verification) and `policy` (IAM policy documents) as a Go module, so their exported API is a compatibility surface too: a breaking change there is a `feat!:`.

The problem it solves: local environments run plaintext, so an IAM auth path is first exercised against real AWS. The classic failure is a service that mints one ElastiCache token at startup and never refreshes it: the first Redis reconnect past the 15-minute TTL re-auths with an expired token, gets `WRONGPASS`, and the pod stays broken for the rest of its life. An in-cluster broker that accepts any token cannot reproduce that. This one can.

## Quick Reference

```sh
make build                     # -> dist/localiam
make install                   # build + copy to ~/.local/bin
make test                      # go test -race ./...
make fmt                       # gofumpt
make vet                       # go vet ./...
make tidy                      # go mod tidy
make image                     # docker build -t localiam:dev .
make clean                     # rm -rf dist
make check                     # what CI runs — push and let CI run it rather than running it locally

go test ./verify/ -run Expired -v
pre-commit install             # once per checkout

# run the two halves locally
./dist/localiam server -listen :8080 -specs ./policy/testdata -token dev
./dist/localiam agent -service api -role-arn arn:aws:iam::000000000000:role/api \
    -listen 127.0.0.1:1338 -register http://localhost:8080 -register-token dev
```

There is no `lint` target: golangci-lint runs as a pre-commit hook and in CI, never by hand.

## Project Structure

```
verify/                    PUBLIC — the verifier: identity, expiry, scope, signature (stdlib only)
  sigv4.go                 independent SigV4 canonicalization + Verify + validateWindow
  request.go               APICall: header-signed API calls (the STS stand-in's), same key derivation
  presigned_call.go        PresignedCall: query-presigned API calls with their signed headers (EKS tokens)
  request_test.go          CROSS-CHECK — STS calls captured from the aws CLI, boto3 and the Go SDK
  presigned_call_test.go   CROSS-CHECK — EKS tokens from `aws eks get-token` and the Go SDK presigner
  principals.go            access key -> secret/ARN/service store, with credential expiry + Sweep
  session.go               session principals: credentials a signed session token carries (SeaweedFS's STS format), and its claims
  s3.go                    S3Request / S3Presigned: S3's canonical request (payload modes, path encoded once)
  s3_body.go               S3Result.Body: aws-chunked decoding, chunk and trailer signatures, body hash and checksums
  s3_test.go               CROSS-CHECK — the Go SDK's S3 client and presigner, minio-go, AWS's chunked example
  stores.go                the four token shapes: ElastiCache, RDS, and BOTH MSK mechanisms
  stores_test.go           CROSS-CHECK tests — vectors minted by third-party implementations
  shapes_test.go           the REAL rds signer, and both path-separator forms
  negative_test.go         rejection tests — expired, tampered, wrong host/user/scope, malformed
policy/                    PUBLIC — per-service spec YAML (podIdentity.permissions), and IAM policy documents
  policy.go                the spec reader the proxies and server authorize by
  document.go              IAM policy document evaluation: Allow/Deny, wildcards, session-policy intersection
internal/                  everything else; promoting out of internal is non-breaking, demoting is not
  issuer/                  the per-pod sidecar: the EKS Pod Identity agent contract
  proxy/                   auth termination in front of a store (resp, redis, postgres, mysql, kafka)
  server/                  the central half: credential registration + verify/authorize API
  sts/                     the STS stand-in (`server -sts-listen`): GetCallerIdentity over the same store; GetAccessKeyInfo; AssumeRole, GetSessionToken and AssumeRoleWithWebIdentity (OIDC tokens checked against the trust file's JWKS) issue sessions signed with the session key, by a trust file
  client/                  verifier client for a REMOTE localiam server
  shell/                   the gated diagnostic shell (github.com/blairham/sh behind a deny-by-default policy)
cmd/localiam/              one file per subcommand: agent, server, proxy, gencerts; main.go dispatches
cmd/sh/                    the gated shell as a binary, installed at /bin/sh in the image
Dockerfile                 one distroless image, every role, gated /bin/sh
charts/localiam/           Helm chart: the server
charts/localiam-sidecar/   Helm library chart: agent and proxy sidecar templates
docs/architecture/         how it all fits — START HERE
docs/design/               per-subsystem living docs
docs/rfcs/                 decisions
```

The public packages are `verify` and `policy`. The container is the product
for the services, whose policy contract is the spec YAML; the S3 gateway's is
the Go API of the two. IAM policy documents are evaluated in `policy` and
nowhere else: an authorization check lives once.

## Code Conventions

- `.golangci.yml` configures golangci-lint v2. Formatters: gofumpt, gci, goimports, golines at 120 cols.
- `.pre-commit-config.yaml` is the lint surface. golangci-lint and gofumpt are pinned in go.mod's `tool` block; the hook `rev` must match the golangci-lint version there.
- Every commit runs the hooks. Never `--no-verify`.
- Every `.go` file starts with the two-line SPDX header (`// SPDX-FileCopyrightText: 2026 Blair Hamilton`, `// SPDX-License-Identifier: Apache-2.0`), then a blank line. The `check-license-headers` hook fails a commit without it; `go-vulncheck` fails one that pulls in a known-vulnerable dependency.
- Open source under Apache-2.0: `LICENSE`, `NOTICE`, `CONTRIBUTING.md` (independence rule + CLA), `CLA.md`, `SECURITY.md` (private advisories; localiam is a test tool, not an auth system), `CODE_OF_CONDUCT.md`. Keep SECURITY.md's list of what localiam is NOT in step with the code.
- Pull request titles are Conventional Commits; see **Releases** above. No AI co-author trailers.
- en-US spelling.
- Comments explain **why**, matching the density of the existing files. A comment that restates the code is noise; a comment recording the failure or the wrong guess that shaped the code is the point.

## 🚨 The independence rule

`verify` is a **deliberately independent** implementation of SigV4 canonicalization. It must never import a client library or helper that **mints** these tokens — and it must not be refactored to share a canonicalization helper with one.

A verifier that shares its canonical form with the minter **cannot detect a canonicalization bug**: both sides are wrong in the same way and the tests go green. The only thing that makes this verifier worth running is that it derives the canonical form separately and is pinned to bytes produced by *other people's* implementations.

Treat "the verifier now imports a minting package" as a review failure, however tidy the diff looks.

## 🚨 Never write a token minter

Layer 2 — minting the SigV4 token — is **already written, in every language services use**: aws-sdk-go-v2 (`feature/rds/auth`, the presigner) and franz-go in Go, `AWS.MSK.Auth` and hand-rolled helpers in .NET, `aws-msk-iam-sasl-signer-js` and `@aws-sdk/rds-signer` in Node, botocore-based providers in Python. They all sign offline; they need credentials, not an endpoint.

localiam issues **credentials** and **validates tokens**. It never mints one. A minter here would mean localiam exercised our code instead of the service's, which is the same tautology the independence rule prevents one layer up.

## 🚨 Two token shapes, and the trap that hid one

```
postgres:5432?Action=connect&...     aws-sdk-go-v2 feature/rds/auth — Go services
postgres:5432/?Action=connect&...    hand-rolled .NET helpers, and the Node minters
```

The verifier originally required the `/` and so rejected every Go service's
token — while the cross-check stayed green, because it presigned through the
GENERIC signer instead of the RDS one pgx services actually call.

**Cross-check against the exact function real clients call, not a cousin of it
that signs the same request.** Pinned by `TestRDSAcceptsTheRealSignersToken` and
`TestBothTokenShapesParse`.

## 🚨 Both MSK SASL mechanisms are in real use

| Client | Mechanism | Envelope | Entry point |
|---|---|---|---|
| Go (franz-go `ManagedStreamingIAM`) | `AWS_MSK_IAM` | JSON, keys lowercased | `verify.MSKAWSMSKIAM` |
| .NET (Confluent.Kafka → `AWS.MSK.Auth`) | `OAUTHBEARER` | base64url presigned URL | `verify.MSKOAuthBearer` |
| Node (`@confluentinc/kafka-javascript` → `aws-msk-iam-sasl-signer-js`) | `OAUTHBEARER` | base64url presigned URL | `verify.MSKOAuthBearer` |

Same SigV4 signature, different wrapper. A broker adapter that handles only one **locks out half the services**.

⚠ In the `AWS_MSK_IAM` envelope, `user-agent` travels in the payload but is added **after** signing, so it is not part of the canonical query. Folding it in makes every signature mismatch. That was this verifier's first wrong guess and `TestMSKAWSMSKIAMCrossCheck` is what caught it — see `mskJSONToCanonical`.

## 🚨 Two different sidecars — do not conflate them

- The **credential agent** (`issuer`) is per-pod, on loopback, because it stands in for the EKS Pod Identity agent, which is per-pod.
- The **auth terminators** (`proxy`) sit in front of the STORES. Putting one next to the client would mean a pod verifying a token it minted itself — anything that can mint can pass that check.

The Kafka terminator is a **Go proxy in front of the brokers**, not a Java broker callback and not a client sidecar: see `docs/rfcs/0002-kafka-auth-termination.md`, which also explains how pointing `KAFKA_ADVERTISED_LISTENERS` at the proxy sidesteps Metadata rewriting entirely.

## 🚨 The MySQL proxy logs in as the client's own user, and holds no credential

MySQL cannot replay the client's login: the client's handshake response answers the greeting's scramble and carries the token. So the proxy logs in to the backend itself, **as the user the client named**, with nothing of its own:

- **IAM accounts are `auth_socket` accounts.** `IDENTIFIED WITH auth_socket AS 'mysql'` lets in, over the Unix socket only, a process whose OS user is `mysql`, and the proxy runs as that user beside mysqld (`-mysql-backend-socket`, `-mysql-backend-os-user`). RDS's own `CREATE USER ... IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'` cannot be taught to a stock MySQL (the plugin's name is compiled into its library), so the proxy rewrites that clause in `CREATE USER` and `ALTER USER` (`rewriteAWSPlugin`). See blairham/kind-aws#53 for the measurements and the alternatives.
- **One backend login tells the two kinds apart.** The proxy names the user with a plugin no account uses (`myPluginProbe`). MySQL answers an `auth_socket` account with an OK at once, and every other account (or an unknown user) with a switch to its password plugin. 🚨 That OK lets the PROXY in; none of the client's bytes may reach the session until its token is verified (`TestMySQLTellsAnUnverifiedClientNothing`).
- **Password accounts are relayed.** The backend's switch goes to the client and the exchange runs between them (`relayLogin`), so the master user and every other password account log in as on RDS, and the proxy never hashes a password. 🚨 A client answer that is an RDS token (`isRDSToken`; caching_sha2_password's full authentication sends the password itself over TLS) is never forwarded: the user is not an IAM user, and it is refused at the IAM layer (`TestMySQLNeverRelaysATokenAsAPassword`, localiam#81). A client with TLS reaches the backend over the socket (with TLS too, given `-mysql-backend-ca`, so `REQUIRE SSL` holds); one without reaches it over TCP, where MySQL never admits an `auth_socket` account.
- 🚨 **`COM_CHANGE_USER` never reaches the socket** (`refuseChangeUser`): it is a login inside a session, and `auth_socket` would let the proxy in as any IAM account. The proxy therefore reads the client's packet framing after login (`myCommands`); the backend's direction is a plain copy.
- Every capability flag that shapes a packet after login (`DEPRECATE_EOF` above all) must match on both legs, or the splice joins two sessions that disagree about the wire format. The greeting offers `myProxyCaps` only as far as the backend has them; compression is never offered, since the proxy reads commands.
- The auth switch to `mysql_clear_password` is **only ever sent over TLS**. A client that did not ask for TLS gets 1045 before it is asked for its token. `TestMySQLNeverAsksForTheTokenInTheClear` pins that on the wire.
- A database named at login is selected only after it (`COM_INIT_DB`), so an unverified client learns nothing about which exist, and a wrong one gets the backend's own error.

## 🚨 The Redis proxy can front a mixed user group

With `-redis-iam-users`, only those users' handshakes are verified as IAM tokens; any other (the default user's AUTH token, a password user) is passed to the backend as it is, so the backend's own auth decides, as in an ElastiCache user group mixing the two. A verified IAM user is logged in to the backend **as that user** with `-redis-backend-password`, a password only the proxy holds, so the backend's ACL for it applies. 🚨 That password must never reach a client, and an IAM user's handshake is never passed on: naming an IAM user with that password still has to verify as a token (`TestMixedUsersBehindTheProxy`).

## 🚨 The Postgres proxy tells a token from a password by its shape

RDS asks a member of `rds_iam` for cleartext (the token) and everyone else for SCRAM, so a token sent for anyone else would be tried as a password. The proxy instead asks **every TLS client** for cleartext (`pgLogin.overTLS`), so a token is recognized whoever it names (`isRDSToken`), and logs in to the backend's Unix socket **as the startup's user**, replaying its startup packet:

- **IAM users are `rds_iam` members**, whom `pg_hba.conf` lets in over the socket by `peer` for the proxy's OS user only (`trust` on 14 and 15, whose `pg_ident.conf` cannot name `+rds_iam`; the socket's `0770` is the gate there). Postgres answers such a login `AuthenticationOk` at once and anyone else with a password challenge: one backend login tells the two kinds apart, as with MySQL. See blairham/kind-aws#52 for the measurements.
- A **token** is verified before the backend is dialed. If Postgres then wants a password, the user is not in `rds_iam` (or does not exist): the proxy closes that login and refuses at the IAM layer, and 🚨 the token never reaches Postgres, not even as a SCRAM proof (`TestATokenForAUserOutsideRdsIamNeverReachesTheBackend`).
- **Anything else is a password**: the proxy answers the backend's SCRAM-SHA-256 (or cleartext; never md5) with it (`scramLogin`, pinned to RFC 7677's exchange). Unlike MySQL, it does hash the password, because the client's SCRAM could not tell it whether a token was inside. If Postgres let the proxy in by peer instead, the user is in `rds_iam`, and a password login for it is refused.
- A client **without TLS** is never asked for cleartext (`TestNoTokenIsAskedForInTheClear`): an `rds_iam` member is refused, and anyone else's exchange is relayed end to end. `-pg-force-ssl` (RDS's `rds.force_ssl`) refuses it with pg_hba's own message first.
- After `AuthenticationOk` the splice is opaque: Postgres has no protocol-level change of user inside a session. A `CancelRequest` (in the clear or after `SSLRequest`) goes to the backend as is; the key the client holds is the backend's own.

## Testing

`go test -race ./...` — CI runs it; locally, narrow with `-run` to the package you touched. Two tiers, and the distinction matters:

- **Cross-check** (`stores_test.go`) — tokens are minted by aws-sdk-go-v2's presigner and by franz-go, never by this package, then verified. Plus frozen golden signatures that catch drift in *either* implementation. This is what keeps the independence rule honest. A changed golden is a finding, not a fix.
- **Negative** (`negative_test.go`) — expired, not-yet-valid, tampered, unknown key, wrong host/service/user, session mismatch, malformed envelopes. `TestAnExpiredTokenIsRejected` is the mint-once-never-refresh bug made executable, paired with `TestATokenInsideItsWindowIsAccepted` so it cannot pass for the wrong reason.

⚠ Tests use AWS's **published** SigV4 example credentials (`AKIDEXAMPLE` / `wJalrX…EXAMPLEKEY`) so a golden vector carries no real secret. `.gitleaks.toml` allowlists those exact strings — never widen that to a pattern like `AKIA[A-Z0-9]{16}`, which would silence the rule that catches a real key.

## Key Dependencies

Test-only, and deliberately so — the verifier itself has no non-stdlib imports:

- `github.com/aws/aws-sdk-go-v2` — the presigner, the **RDS signer** (`feature/rds/auth`, the function pgx-based services call) and the **container credentials provider** (`credentials/endpointcreds`, the one a Pod Identity pod uses), all for cross-check vectors.
- `github.com/aws/aws-sdk-go-v2/service/sts` — the real STS client, driving the STS stand-in end to end, request signing and XML parsing both (`internal/sts/sts_test.go`).
- `github.com/aws/aws-sdk-go-v2/service/s3` — the real S3 client and presigner, signing `PutObject` in each payload mode it uses and presigned URLs against an httptest server (`verify/s3_test.go`).
- `github.com/minio/minio-go/v7` — its client and streaming signer, for the signed aws-chunked modes (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]`), which the AWS SDK for Go never signs.
- `github.com/twmb/franz-go` — `sasl/aws`, to mint `AWS_MSK_IAM` cross-check vectors.
- `github.com/go-sql-driver/mysql` — the real MySQL client, driving the MySQL proxy through the auth switch to `mysql_clear_password` (`mysql_test.go`). `TestMySQLAgainstARealServer` runs it against a real `mysql:8.4` only when `LOCALIAM_MYSQL_E2E_SOCKET` is set, from a container running as mysqld's `mysql` user; its doc comment has the `docker run`s.
- `github.com/go-jose/go-jose/v4` — mints the OIDC tokens and the JWKS `AssumeRoleWithWebIdentity` is tested with (`internal/sts/webidentity_test.go`), so the token verifier is checked against another implementation's signatures and key encoding.
- `github.com/twmb/franz-go/pkg/kfake` — an in-process Kafka broker, so the Kafka proxy's per-topic authorization is tested end to end with a real client (`kafka_authz_test.go`).

Non-test dependencies are `go.yaml.in/yaml/v3` (policy — the maintained successor to the archived `gopkg.in/yaml.v3`), `github.com/blairham/sh` (the gated shell) and stdlib. `verify` itself has **no** non-stdlib imports, by the independence rule.

## Documentation

`docs/README.md` indexes the layout.

- **Start with `docs/architecture/iam-auth.md`** — the three layers, the policy model, the token shapes.
- `docs/design/token-verification.md` before changing anything in `verify/`.
- `docs/rfcs/0001-credential-issuance-topology.md` for why the agent is a sidecar.
- `docs/rfcs/0002-kafka-auth-termination.md` for why Kafka is a Go proxy.
