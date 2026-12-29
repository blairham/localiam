# Design: Data-plane token verification

**Status:** Built — `verify` package complete and tested.
**Code:** `verify/`

## Purpose

Let a local cluster authenticate to Redis, Postgres and Kafka using the **same IAM
token path AWS enforces**, so IAM auth bugs surface on a laptop instead of after
deploy.

## The problem

AWS uses three different data-plane auth mechanisms, all SigV4-derived but each
validated by a different AWS server:

| Store | Mechanism | Typical minter |
|---|---|---|
| Redis | ElastiCache IAM — presigned `elasticache:connect` URL as the AUTH password | aws-sdk-go-v2 presigner (Go), hand-rolled helpers (.NET, Node), botocore providers (Python) |
| Postgres | RDS IAM — presigned `rds-db:connect` URL as the password | `feature/rds/auth` (Go), `@aws-sdk/rds-signer` (Node), hand-rolled helpers (.NET) |
| Kafka | MSK IAM — presigned `kafka-cluster:Connect`, two SASL mechanisms | franz-go (Go), `AWS.MSK.Auth` (.NET), `aws-msk-iam-sasl-signer-js` (Node) |

Local environments run all three in plaintext. The gap is not hypothetical: a
service that mints one ElastiCache token at startup and reuses it for the pod's
life works until the connection drops — which may be days later — and then the
reconnect re-auths with the long-expired token and gets `WRONGPASS`. No
plaintext environment can catch it.

## Why not LocalStack

LocalStack covers **one of the three, unvalidated**:

- **ElastiCache** — Pro tier, and "doesn't support … users/passwords". No IAM auth.
- **MSK** — IAM auth is an open enhancement request, still backlog. Not implemented.
- **RDS** — supports the mechanics, but the docs say outright that "IAM
  authentication is not yet validated at this stage". Any token works.

So LocalStack would be a paid dependency that still leaves all three verification
hooks to write. The minting side needs it even less: every token generator signs
**offline** — pure SigV4 over resolved credentials, no AWS call. The entire gap
is verification.

## The design

Because localiam mints its own credentials, it knows every access key → secret
mapping, so verification is local HMAC: re-sign the presented token and compare.
No network call anywhere in the path.

```
client (unchanged code) --token--> proxy --> verify.Verify --> allow/deny
                                     |
                              Store: accessKeyId -> secret, ARN
```

### 🚨 Independence, not reuse

The verifier is a **separate implementation** of SigV4 canonicalization and must
never share one with the minters. A shared canonical form makes a
canonicalization bug undetectable — both sides wrong the same way, tests green.

It is instead pinned to bytes from third-party implementations: aws-sdk-go-v2's
presigner and franz-go. This caught a real bug on the first run — the initial
`AWS_MSK_IAM` reconstruction folded `user-agent` into the signed query, which
franz-go's vector rejected immediately. A self-referential test would have
passed and shipped it.

### Fidelity target: lifecycle, not policy

The verifier checks identity, expiry, scope, action and host. It does **not**
evaluate IAM policy ("may this role write that topic") — that lives in `policy`,
deliberately small. The bugs actually being chased are mint-once-never-refresh,
stale token on reconnect, and refresh callbacks that never fire — all lifecycle.

## S3 requests

`verify.S3Request` and `verify.S3Presigned` are for an S3 gateway that imports
localiam as a Go module. S3 departs from every other service's SigV4 in three
ways, each of which breaks a verifier written for the rest:

- **The payload hash is the client's.** `x-amz-content-sha256` names it: a hex
  SHA-256, `UNSIGNED-PAYLOAD`, or one of the aws-chunked modes. A hex hash
  binds the body only once the body is read, so that check moves to the end of
  `S3Result.Body`, which returns the decoded payload and, instead of `io.EOF`,
  the error that invalidates the request. A gateway reads it to `io.EOF` before
  committing anything. When the request declares its length (`Content-Length`,
  or `x-amz-decoded-content-length` for aws-chunked), the read that returns the
  last declared byte first reads the body to its end and returns the verdict
  with that byte, so a gateway that reads exactly the declared length
  (`io.ReadFull`, `io.CopyN`) still gets it.
- **aws-chunked bodies carry their own signatures.** In
  `STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]` each chunk's signature chains
  from the previous one, the first from the request's; no byte of a chunk is
  returned before its signature verifies, and a trailer signature covers the
  trailing checksums. `STREAMING-UNSIGNED-PAYLOAD-TRAILER` has no chunk
  signatures, and its trailing checksum (CRC32, CRC32C, CRC64NVME, SHA-1,
  SHA-256) is checked against the decoded body.
- **The path is encoded once.** Every other service signs the already-encoded
  path encoded again; S3 does not, and keeps empty segments.

Every `x-amz-*` header present must be signed, as S3 requires, so a relay
cannot add `x-amz-copy-source` to a signed request. A presigned URL's
`X-Amz-Expires` is required and at most seven days.

The cross-check is three clients: aws-sdk-go-v2's S3 client (hex, unsigned and
unsigned-trailer `PutObject`) and presigner, minio-go's streaming signer and
client (the signed chunked modes, which the AWS SDK for Go does not sign), and
AWS's own published chunked-upload example, whose seed and chunk signatures are
pinned in `TestS3StreamingAWSExample`.

A session credential's claims come back on `Result.Session` (role, principal,
`pol`, `spol`, `svc`, expiry), and `policy.Authorize` evaluates the documents
they name, intersecting the session policy with the base as STS does.

## The four token shapes

Three stores, but **four** shapes, because real clients use both MSK SASL
mechanisms — Go via franz-go sends `AWS_MSK_IAM`, .NET via Confluent.Kafka sends
`OAUTHBEARER`. Same signature, different envelope. An adapter that handles one
locks out half the services.

Parameter **order** is never load-bearing: hand-rolled helpers often append
`X-Amz-Signature` last while aws-sdk-go-v2 sorts it in, so the parser lifts the
signature out by name and re-sorts the remainder canonically.

Neither is the **path separator**: aws-sdk-go-v2's RDS signer emits
`host:port?Action=…` while hand-rolled and Node minters emit `host:port/?Action=…`.
Both parse, and the canonical path is normalized to `/`. See
[architecture/iam-auth.md § Two token shapes](../architecture/iam-auth.md#two-token-shapes)
for why that one nearly shipped broken.

## Not built

- **STS shim** — `AssumeRole` issuing short-TTL credentials into the store, for
  credential-level expiry on top of token-level.

⚠ A terminating proxy adds a hop for the connection's life. Fine for
correctness testing, not for performance testing. It should be opt-in, not the
default.
