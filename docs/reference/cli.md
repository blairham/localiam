# CLI reference

One binary, four subcommands. Every role runs from the same binary and the
same image; the subcommand picks the role.

```
localiam agent     [flags]   run the per-pod credential sidecar
localiam server    [flags]   run the central verifier
localiam proxy     [flags]   run an auth-terminating proxy beside a store
localiam gen-certs [flags]   emit a CA + server keypair for the TLS-terminating proxies
```

`localiam <command> -h` prints the same flags as below. Flags that can also come
from the environment say so; **a flag given on the command line wins over the
environment**. The environment exists because Kubernetes and compose templating
substitute into `env:` values but not into `args`.

## `localiam agent`

The per-pod sidecar. Serves the EKS Pod Identity agent contract on loopback, so
the workload's unchanged AWS SDK fetches credentials from it and signs its own
tokens. Each credential it issues is pushed to the server.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `-service` | | *(required)* | Workload name, e.g. `api`. Selects the workload's grants from its [service spec](policy.md). |
| `-role-arn` | | *(required)* | Role the issued credentials authenticate as, e.g. `arn:aws:iam::000000000000:role/api`. |
| `-listen` | | `127.0.0.1:1338` | Address for the Pod Identity contract. **Must be loopback**: the AWS SDK refuses `AWS_CONTAINER_CREDENTIALS_FULL_URI` over plain HTTP anywhere else. |
| `-register` | `LOCALIAM_REGISTER_URL` | | Base URL of the server to push credentials to. Empty means credentials are issued but never registered, so no token minted from them will verify. |
| `-register-token` | `LOCALIAM_REGISTER_TOKEN` | | Bearer token the server's `-token` demands. |
| `-token-file` | | | File whose contents the request's `Authorization` header must match (the Pod Identity `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`). **Empty accepts any non-empty header.** |
| `-ttl` | | `15m` | Credential lifetime. Minimum `30s`. Shortening it compresses the mint-once-never-refresh window from hours into minutes. |
| `-account-id` | | `000000000000` | Account id echoed to the SDK. |

The workload points at the agent with:

```sh
AWS_CONTAINER_CREDENTIALS_FULL_URI=http://127.0.0.1:1338/v1/credentials
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=/var/run/localiam/token   # or AWS_CONTAINER_AUTHORIZATION_TOKEN=…
```

The agent hands the same credential to every request until it is within a minute
of expiry, as the real agent does; see `internal/issuer`. If registration fails,
the credential request fails too — a credential the verifier has never heard of
would only surface later as an unexplainable signature rejection.

## `localiam server`

The central verifier: holds every registered credential and answers the
[HTTP API](http-api.md). It can also host the proxies in the same process.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `-listen` | | `:8080` | Address for the HTTP API. |
| `-region` | | `us-east-1` | AWS region tokens must be scoped to. |
| `-token` | | | Bearer token agents must present to register. **Required** — the server refuses to start without one. |
| `-specs` | | | Directory of service spec `*.yaml` files to enforce. Empty means authenticate only, never authorize. See [Policy](policy.md). |
| `-principals` | | | JSON file of bootstrap principals to preload — for init containers that run before any sidecar is up. See [Bootstrap principals](#bootstrap-principals). |
| `-session-key-file` / `-session-issuer` | | | A base64 signing key, and the issuer its session tokens must name: credentials whose session token it signed verify without being registered. |
| `-reload-interval` | | `0` | Re-read `-principals`, `-specs` and `-session-key-file` this often and take up a change without a restart. See [Reloading the configuration](#reloading-the-configuration). `0` reads them once, at start. |
| `-sts-listen` | | | Also serve the [STS stand-in](#the-sts-stand-in) here, e.g. `:8081`. Empty disables it. |
| `-redis-proxy-listen` | | | Also run the Redis proxy here, e.g. `:6379`. Empty disables it. |
| `-redis-backend` | | | The real Redis the proxy fronts. |
| `-redis-replication-group` | | | ElastiCache replication group id tokens must be signed against. |
| `-pg-proxy-listen` | | | Also run the Postgres proxy here, e.g. `:5432`. |
| `-pg-backend` | `LOCALIAM_PG_BACKEND` | | The real Postgres the proxy fronts. |
| `-pg-host` | `LOCALIAM_PG_HOST` | `postgres` | Hostname RDS tokens are signed against — what the **workload** was configured with. |
| `-pg-port` | `LOCALIAM_PG_PORT` | `5432` | Port RDS tokens are signed against. |
| `-kafka-proxy-listen` | | | Also run the Kafka proxy here, e.g. `:9094`. |
| `-kafka-backend` | `LOCALIAM_KAFKA_BACKEND` | | The real broker's PLAINTEXT listener. |
| `-kafka-tls-cert` / `-kafka-tls-key` | | | PEM keypair presented to Kafka clients. |

### Reloading the configuration

With `-reload-interval`, the server re-reads its files on that period and, when
any changed, takes the change up whole: the preloaded principals are replaced
(a principal an agent registered is kept), the specs are replaced, and the
session key is replaced. A change that does not parse is refused whole and the
server keeps what it held, so a half-written update never replaces a working
configuration. This is what a Kubernetes Secret volume needs: the kubelet
updates the files in place, and a server that read them only at start would
need a restart for every change.

`GET /v1/config` answers what the server holds, so whoever changed the files can
tell when it has taken them up: each file's path and the SHA-256 of the exact
bytes held, the time and count of reloads, and the last reload's error when the
files on disk could not be taken up. Digests only; the files' content is never
served.

```json
{"loadedAt": "2026-12-17T18:00:00Z", "files": {"/etc/localiam/principals.json": "sha256:5e1c..."}, "reloads": 2}
```

| Env | Meaning |
|---|---|
| `LOCALIAM_SHELL_TOKEN` | Mounts the gated diagnostic shell at `POST /debug/sh`. Unset means the endpoint does not exist (404). See [the shell](../../internal/shell/README.md). |
| `HOSTNAME` | Names this pod in the shell's audit trail. |

Proxies hosted by `localiam server` go through the same verification and
connect policy as `/v1/verify`, so where a proxy runs does not change what it
enforces.

The server-hosted Kafka proxy has no `-kafka-host`: it expects tokens signed
against the AWS regional endpoint (`kafka.<region>.amazonaws.com`).

## `localiam proxy`

Auth-terminating proxies, run as a sidecar **in the store's own pod**, in front
of a store that runs with authentication disabled. Each verifies the client's
token against a remote server, then splices the connection through untouched.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `-verify-url` | `LOCALIAM_VERIFY_URL` | *(required)* | Base URL of the server. |
| `-redis-listen` | | | Serve the Redis proxy here, e.g. `:6379`. |
| `-redis-backend` | `LOCALIAM_REDIS_BACKEND` | `127.0.0.1:6380` | The real Redis, normally on loopback in this pod. |
| `-redis-replication-group` | | | ElastiCache replication group id tokens must be signed against. |
| `-redis-tls-cert`, `-redis-tls-key` | | | The PEM certificate and key Redis clients are shown. Empty serves plaintext; ElastiCache IAM needs TLS. |
| `-redis-iam-users` | `LOCALIAM_REDIS_IAM_USERS` | | Comma-separated users that log in by IAM token. Any other login (the default user's AUTH token, a password user) goes to the backend as it is, and the backend decides, as in an ElastiCache user group that mixes the two. Empty: every login is IAM. |
| `-redis-backend-password` | `LOCALIAM_REDIS_BACKEND_PASSWORD` | | What the proxy logs a verified IAM user in to the backend with, **as that user**, so the backend's ACL for it applies. Give each IAM user this password on the backend and give it to no one else; the env var keeps it out of the process list. Empty: the backend has no auth. |
| `-pg-listen` | | | Serve the Postgres proxy here, e.g. `:5432`. |
| `-pg-backend` | `LOCALIAM_PG_BACKEND` | `127.0.0.1:5433` | The real Postgres, normally on loopback. |
| `-pg-host` | `LOCALIAM_PG_HOST` | `postgres` | Hostname RDS tokens are signed against. |
| `-pg-port` | `LOCALIAM_PG_PORT` | `5432` | Port RDS tokens are signed against. |
| `-mysql-listen` | | | Serve the MySQL proxy here, e.g. `:3306`. |
| `-mysql-backend` | `LOCALIAM_MYSQL_BACKEND` | `127.0.0.1:3307` | The real MySQL's TCP address, normally on loopback. A client that did not ask for TLS is logged in through it. |
| `-mysql-backend-socket` | `LOCALIAM_MYSQL_BACKEND_SOCKET` | `/var/run/mysqld/mysqld.sock` | The real MySQL's Unix socket, in a directory shared with this container. Every other client is logged in over it. |
| `-mysql-backend-os-user` | `LOCALIAM_MYSQL_BACKEND_OS_USER` | `mysql` | The OS user this process runs as, by the name mysqld's `/etc/passwd` gives its uid (999 in the official images). IAM users are `auth_socket` accounts `AS` this name. |
| `-mysql-backend-ca` | | | PEM CA of mysqld's own certificate, issued for `localhost`. Set, the socket carries TLS, so accounts with `REQUIRE SSL` (AWS's documented IAM user) can log in. |
| `-mysql-host` | `LOCALIAM_MYSQL_HOST` | `mysql` | Hostname RDS tokens are signed against. |
| `-mysql-port` | `LOCALIAM_MYSQL_PORT` | `3306` | Port RDS tokens are signed against. |
| `-mysql-tls-cert` / `-mysql-tls-key` | | *(self-signed)* | PEM keypair presented to MySQL clients, re-read at every handshake, so a renewal needs no restart. |
| `-kafka-listen` | | | Serve the Kafka proxy here, e.g. `:9094`. |
| `-kafka-backend` | `LOCALIAM_KAFKA_BACKEND` | `127.0.0.1:9095` | The broker's PLAINTEXT listener, normally on loopback. |
| `-kafka-host` | `LOCALIAM_KAFKA_HOST` | | Broker hostname clients dial and sign against. Empty means the AWS regional endpoint. A comma-separated list names every broker one proxy spec serves (a StatefulSet's sidecar): a connection's token must then be signed for the name it dialed (its TLS SNI) when that is in the list, and for the first entry otherwise. Tokens signed against the regional endpoint are accepted either way, because the Python and Node MSK signers always sign that. |
| `-kafka-tls-cert` / `-kafka-tls-key` | | | PEM keypair presented to Kafka clients. |

At least one of `-redis-listen`, `-pg-listen`, `-mysql-listen`, `-kafka-listen` is required.

**TLS.** Real clients demand TLS for IAM auth. The Postgres proxy terminates
TLS itself with a certificate generated at startup: clients use
`sslmode=require`, which encrypts but does not verify, so nothing needs to trust
it. The MySQL proxy does the same: clients connect with `tls=skip-verify`
(go-sql-driver) or `--ssl-mode=REQUIRED` and `allowCleartextPasswords=true` /
`--enable-cleartext-plugin`, and a client that does not ask for TLS gets
access denied before it is ever asked for its token. For clients that verify
the RDS CA (`--ssl-mode=VERIFY_IDENTITY`), give it a certificate for
`-mysql-host` from a CA they trust with `-mysql-tls-cert` and
`-mysql-tls-key`.

**MySQL logins.** The proxy logs in to MySQL as the user the client names, and
holds no credential. mysqld needs `--plugin-load-add=auth_socket.so`, and the
proxy shares its socket's directory and runs as `-mysql-backend-os-user`'s uid.
An IAM user is created as on RDS, `CREATE USER jane IDENTIFIED WITH
AWSAuthenticationPlugin AS 'RDS'`: the proxy rewrites that clause to
`IDENTIFIED WITH auth_socket AS 'mysql'`, which lets the proxy, and only it,
log in as her over the socket once her token verifies. A user with a password
logs in with it, the proxy relaying MySQL's own exchange. A user that does not
exist is refused, token or not. `COM_CHANGE_USER` over TLS is refused and ends
the session; `COM_RESET_CONNECTION` is unaffected.

The Kafka proxy needs a certificate its clients **trust** (franz-go and the
librdkafka clients verify against the system pool), so give it one from
`gen-certs` and point clients' `SSL_CERT_FILE` at the CA. Without
`-kafka-tls-cert` it presents a self-signed certificate for `-kafka-host` (or
`kafka`), which a verifying client rejects.

## `localiam gen-certs`

Writes `ca.pem`, `server.pem` and `server-key.pem`: a throwaway CA and a server
keypair it signed, for the Kafka proxy, or for mysqld's own certificate
(`-hosts localhost`), which `-mysql-backend-ca` verifies.

| Flag | Default | Meaning |
|---|---|---|
| `-hosts` | `localiam,localhost` | Comma-separated DNS names for the server certificate — the names clients dial. |
| `-out` | `.` | Directory to write the three files into. |

`server-key.pem` is a real private key. It is written `0600`, and `.gitignore`
ignores `/certs/`; never commit it.

## Bootstrap principals

A pod's init containers run before any sidecar starts, so an init step that
needs credentials (a schema migration, say) cannot reach the agent. `-principals`
preloads long-lived static credentials for that case:

```json
[
  {
    "accessKeyId": "AKIDMIGRATE00000000",
    "secretKey": "not-a-real-secret-local-only",
    "arn": "arn:aws:iam::000000000000:role/migrate",
    "service": "migrate"
  }
]
```

`accessKeyId` and `secretKey` are required, except in an entry that only
[names a service](#services-without-a-key). `sessionToken`, `expiration`
(RFC 3339) and `sessionName` (the role session the [STS stand-in](#the-sts-stand-in)
answers with) are optional; a principal with an `expiration` stops verifying after
it. The init step sets `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` to the same
values. The proper fix is a native sidecar (`restartPolicy: Always` on an init
container, Kubernetes ≥ 1.29), which starts before other init containers.

### Services without a key

With `-session-key-file`, a session verifies only while the server holds a
principal of the service its `svc` claim names, so removing that principal
refuses the service's sessions at once, before they expire. An entry with a
`service` and neither `accessKeyId` nor `secretKey` holds the service for that
purpose alone. It is not a credential: no request can sign in with it.

```json
[{"service": "app.api"}]
```

## The STS stand-in

`-sts-listen` serves the STS Query API over the same principals the verifiers
use, registered or preloaded, so a workload's `aws sts get-caller-identity` is
answered here instead of reaching AWS with keys AWS never issued. Point a client
at it with `AWS_ENDPOINT_URL_STS=http://<addr>` (every current SDK and the AWS
CLI read it). It serves plain HTTP, as an in-cluster endpoint.

`GetCallerIdentity`, `GetAccessKeyInfo`, `AssumeRole`, `GetSessionToken` and
`AssumeRoleWithWebIdentity` are answered; every other action is `InvalidAction`.
`AssumeRoleWithWebIdentity` is unsigned, as in AWS (its token is the
credential); every other is answered signed either way a client signs it: in the `Authorization` header, or **presigned** in the query string.
The presigned form is an EKS token: `aws eks get-token` and aws-iam-authenticator presign a
`GET /?Action=GetCallerIdentity` with `x-k8s-aws-id` (the cluster's name)
signed, and whatever verifies the token (a Kubernetes authentication webhook)
replays the URL with that header to learn who holds it. Decode the token
(`k8s-aws-v1.` then base64url) to the URL, point its host at `-sts-listen`,
and send it with the `x-k8s-aws-id` header: a token for another cluster, or
replayed without the header, is `SignatureDoesNotMatch`. A presigned URL with
no `X-Amz-Expires` (the Go SDK's presigner writes none) is good for 15
minutes.

The answer to `GetCallerIdentity` follows the principal's `arn`:

| `arn` | `Arn` answered | `UserId` |
|---|---|---|
| `arn:aws:iam::<acct>:role/<path>/<name>` | `arn:aws:sts::<acct>:assumed-role/<name>/<session>` | `AROA...:<session>` |
| `arn:aws:iam::<acct>:user/<name>` | the same ARN | `AIDA...` |
| `arn:aws:iam::<acct>:root` | the same ARN | `<acct>` |

`<session>` is the principal's optional `sessionName`, else its `service`,
else its access key. The `AROA`/`AIDA` ids are derived from the ARN, so they are
stable across restarts and shared by every session of one role.

Requests are verified as AWS verifies them: SigV4 in the `Authorization`
header, scoped to service `sts` in any region (the global endpoint signs as
`us-east-1`), over the body as received, within 15 minutes of the server's
clock. Refusals carry AWS's codes:

| Cause | Code |
|---|---|
| no `Authorization` header | `MissingAuthenticationToken` |
| malformed `Authorization` header | `IncompleteSignature` |
| unknown access key, or the wrong `sessionToken` for one that has one | `InvalidClientTokenId` |
| wrong secret, tampered body or host, another service's scope, a stale or future signature | `SignatureDoesNotMatch` |
| a principal past its `expiration` | `ExpiredToken` |

### AssumeRole and GetSessionToken

Both issue a session credential in the format `-session-key-file` verifies
(SeaweedFS's stateless STS session), signed with that key: it is registered
nowhere, and every localiam (and SeaweedFS) holding the key verifies it.
Without `-session-key-file` there is nothing to sign with, and both stay
`InvalidAction`.

Who may assume which role is `-trust-file`, the stand-in for the roles' trust
policies. It names, per role ARN, the principals that may assume it:

```yaml
roles:
  arn:aws:iam::111122223333:role/reader:
    - arn:aws:iam::111122223333:role/app                    # every session of the role
    - arn:aws:iam::111122223333:user/ci
    - arn:aws:sts::111122223333:assumed-role/app/batch-*    # some of its sessions
```

A principal is named by the ARN it was registered with, by the ARN
`GetCallerIdentity` answers for it, or, for a role's session, by the role's
ARN without its path. A trailing `*` matches any rest; nothing else is a
wildcard. A role the file does not name cannot be assumed, and without the file
none can (`AccessDenied`, in AWS's words). It is not an IAM policy document:
no conditions, no `Deny`, no service principals; federated ones are
`webIdentity:`, below. With
`-reload-interval` it is reloaded like the other files; one that does not
parse keeps the trust held.

- **AssumeRole** answers `AssumedRoleUser` in the shape `GetCallerIdentity`
  gives the session (`assumed-role/<name>/<RoleSessionName>`). `DurationSeconds`
  is 900 to 3600, an hour by default: a role here has the default
  `MaxSessionDuration`, which is also AWS's cap on a chained role. An issued
  session may assume the next role, as its trust allows. `RoleSessionName` must
  match `[\w+=,.@-]{2,64}`. Session tags and session policies are accepted and
  not applied: what a credential may do on the data planes is its service's
  spec.
- **GetSessionToken** answers an IAM user or the root user with a session of
  itself, 12 hours by default and up to 36. A role's credentials, or a
  session's, are `AccessDenied`, as in AWS.
- **An issued session belongs to the caller's service.** A session resolves
  only while a principal of its service is held, so removing the caller's
  principal ends the sessions it was issued too, and the data planes authorize
  it by the caller's spec. A caller with no `service` is refused
  (`AccessDenied`), since its session would never resolve.

### AssumeRoleWithWebIdentity

IRSA's call: a pod with `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` trades
its projected service account token for the role's session. It needs
`-session-key-file`, like the other issuing actions, and `-trust-file` names
the OIDC providers whose tokens it accepts and who each may assume:

```yaml
webIdentity:
  arn:aws:iam::111122223333:role/web:
    - issuer: https://kubernetes.default.svc.cluster.local
      subject: system:serviceaccount:shop:web       # a trailing * matches any rest
      service: web                                  # the service the session is of
providers:
  - issuer: https://kubernetes.default.svc.cluster.local
    audience: sts.amazonaws.com                     # the default
    jwks: {"keys": [...]}                           # kubectl get --raw /openid/v1/jwks
```

The token must be an RS256 or ES256 JWT from a listed issuer, signed by one of
its `jwks` keys (the one its `kid` names, when it names one), unexpired, past
its `nbf`, and carrying the provider's audience. The keys are given, never
fetched: a cluster's issuer is its API server, whose JWKS takes a credential
to read, and a stand-in that fetched keys would trust whatever answered.
Refusals carry AWS's codes: `ExpiredTokenException` for an expired token,
`InvalidIdentityToken` for any other bad token, an unknown issuer or another
audience, and `AccessDenied` for a token no entry of the role trusts.

The session is of the entry's `service`, as `AssumeRole`'s is of its caller's:
that service's spec authorizes it on the data planes, and it resolves only
while a principal of that service is held. The answer carries
`SubjectFromWebIdentityToken`, `Provider` (the issuer) and `Audience`.

### GetAccessKeyInfo

AWS decodes the account from any key id it issued. localiam's key ids are
whatever its principals name, so it answers from what it holds: the caller's
own key (a session's included) and every key in the store. A session key in
someone else's hands is held nowhere (its token is the credential), so it is
`InvalidParameterValue`, as is any other key localiam does not hold.

## Environment variables, all in one place

| Variable | Used by | Meaning |
|---|---|---|
| `LOCALIAM_REGISTER_URL` | agent | `-register` |
| `LOCALIAM_REGISTER_TOKEN` | agent | `-register-token` |
| `LOCALIAM_VERIFY_URL` | proxy | `-verify-url` |
| `LOCALIAM_REDIS_BACKEND` | proxy | `-redis-backend` |
| `LOCALIAM_REDIS_IAM_USERS` | proxy | `-redis-iam-users` |
| `LOCALIAM_REDIS_BACKEND_PASSWORD` | proxy | `-redis-backend-password` |
| `LOCALIAM_PG_BACKEND` | proxy, server | `-pg-backend` |
| `LOCALIAM_PG_HOST` | proxy, server | `-pg-host` |
| `LOCALIAM_PG_PORT` | proxy, server | `-pg-port` |
| `LOCALIAM_MYSQL_BACKEND` | proxy | `-mysql-backend` |
| `LOCALIAM_MYSQL_HOST` | proxy | `-mysql-host` |
| `LOCALIAM_MYSQL_PORT` | proxy | `-mysql-port` |
| `LOCALIAM_MYSQL_BACKEND_SOCKET` | proxy | `-mysql-backend-socket` |
| `LOCALIAM_MYSQL_BACKEND_OS_USER` | proxy | `-mysql-backend-os-user` |
| `LOCALIAM_KAFKA_BACKEND` | proxy, server | `-kafka-backend` |
| `LOCALIAM_KAFKA_HOST` | proxy | `-kafka-host` |
| `LOCALIAM_SHELL_TOKEN` | server | mounts `POST /debug/sh` |

The server's registration `-token` has no environment variable; pass it as an
argument from a Secret.
