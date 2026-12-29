# Changelog

A release's notes are its section here. From the release after 0.0.8 on,
release-please writes each section from the Conventional Commit titles of
the pull requests it carries (see [CONTRIBUTING.md](CONTRIBUTING.md)); edit a
title, not this file.

The project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The sections for v0.0.4 and earlier were reconstructed from those releases'
notes when this file was started.

## [0.10.1](https://github.com/blairham/localiam/compare/v0.10.0...v0.10.1) (2026-12-29)


### Fixed

* **policy:** refuse what IAM refuses and match a wildcard in the value ([#143](https://github.com/blairham/localiam/issues/143)) ([8d02aa2](https://github.com/blairham/localiam/commit/8d02aa275cc175319b35de3cb040a60fb23c33ee))
* **verify:** bound SignedHeaders, sort the canonical query by pair, and keep session claims ([5ff74f4](https://github.com/blairham/localiam/commit/5ff74f4e93769edb0dff37b25c71e1ad4c1094c5))
* **verify:** give an S3 body's verdict with its last declared byte ([#145](https://github.com/blairham/localiam/issues/145)) ([e0998ea](https://github.com/blairham/localiam/commit/e0998ea163de10fe0e3a488e3a51e89fc01f5a6b))

## [0.10.0](https://github.com/blairham/localiam/compare/v0.9.0...v0.10.0) (2026-12-29)


### Added

* **verify:** S3 requests, presigned S3 URLs and session claims; export the policy package ([#114](https://github.com/blairham/localiam/issues/114)) ([6f34355](https://github.com/blairham/localiam/commit/6f343556c8262ee48f505277d0092b72b5b0c3b9)), closes [#113](https://github.com/blairham/localiam/issues/113)

## [0.9.0](https://github.com/blairham/localiam/compare/v0.8.0...v0.9.0) (2026-12-22)


### Added

* **kafka:** filter Metadata to the topics a service may describe ([#102](https://github.com/blairham/localiam/issues/102)) ([225ebb5](https://github.com/blairham/localiam/commit/225ebb51a7d4ba5935bcb246d6bbcfa908d5ff89))

## [0.8.0](https://github.com/blairham/localiam/compare/v0.7.0...v0.8.0) (2026-12-22)


### Added

* **kafka:** authorize the admin APIs like MSK ([#100](https://github.com/blairham/localiam/issues/100)) ([8dd5cbe](https://github.com/blairham/localiam/commit/8dd5cbeb4174f29c08a332b73e6b0bef9ff35e5f))
* **sts:** answer AssumeRoleWithWebIdentity and GetAccessKeyInfo ([#96](https://github.com/blairham/localiam/issues/96)) ([c22fad4](https://github.com/blairham/localiam/commit/c22fad4a67a96d6b2209e5e3e606c3e9da3bbac2))


### Fixed

* **kafka:** hold transaction.version at 1 with Produce under authorization ([#101](https://github.com/blairham/localiam/issues/101)) ([fefb6f8](https://github.com/blairham/localiam/commit/fefb6f889ec0a2730db985d2a0a12e4edbbf484f))

## [0.7.0](https://github.com/blairham/localiam/compare/v0.6.0...v0.7.0) (2026-12-21)


### Added

* **sts:** answer AssumeRole and GetSessionToken with session credentials ([#94](https://github.com/blairham/localiam/issues/94)) ([43fd82c](https://github.com/blairham/localiam/commit/43fd82c77aa99f958e383d0f0f14cab9be915c3e))
* **sts:** answer presigned GetCallerIdentity, the EKS token form ([#92](https://github.com/blairham/localiam/issues/92)) ([f5d2e34](https://github.com/blairham/localiam/commit/f5d2e34c35b30e0ff3f572caa51db41259e2fe32))

## [0.6.0](https://github.com/blairham/localiam/compare/v0.5.0...v0.6.0) (2026-12-21)


### Added

* **proxy:** log in to a SASL_PLAINTEXT Kafka backend as a broker user ([#89](https://github.com/blairham/localiam/issues/89)) ([06d0aad](https://github.com/blairham/localiam/commit/06d0aade49484b4026092d21c9feb962fa0cd7e7))

## [0.5.0](https://github.com/blairham/localiam/compare/v0.4.0...v0.5.0) (2026-12-21)


### Added

* **proxy:** one Kafka proxy spec serves every broker, checking the name each client dialed ([#87](https://github.com/blairham/localiam/issues/87)) ([ba721d1](https://github.com/blairham/localiam/commit/ba721d18b9dc6c5f57efbf68292bcbbaf86a2551))

## [0.4.0](https://github.com/blairham/localiam/compare/v0.3.0...v0.4.0) (2026-12-21)


### Added

* **proxy:** the Redis proxy serves TLS and fronts a mixed ElastiCache user group ([#85](https://github.com/blairham/localiam/issues/85)) ([70c9f5f](https://github.com/blairham/localiam/commit/70c9f5f2e12823724e21f845b1aa9c77207a6a3c))

## [0.3.0](https://github.com/blairham/localiam/compare/v0.2.0...v0.3.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* **proxy:** Postgres IAM users are rds_iam roles, beside password logins ([#82](https://github.com/blairham/localiam/issues/82))

### Added

* **proxy:** Postgres IAM users are rds_iam roles, beside password logins ([#82](https://github.com/blairham/localiam/issues/82)) ([497eb3e](https://github.com/blairham/localiam/commit/497eb3ef73b5c538a9efe1ba385ccabc2a615d4a))


### Fixed

* **proxy:** never relay an RDS IAM token to MySQL as a password ([#84](https://github.com/blairham/localiam/issues/84)) ([737d37b](https://github.com/blairham/localiam/commit/737d37b653cfeb3bb21bcfbeaf653e885aeb48d9)), closes [#81](https://github.com/blairham/localiam/issues/81)

## [0.2.0](https://github.com/blairham/localiam/compare/v0.1.0...v0.2.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **proxy:** -mysql-backend-user, -mysql-backend-user-password-login and LOCALIAM_MYSQL_BACKEND_PASSWORD are gone. mysqld needs --plugin-load-add=auth_socket.so, and the proxy shares its socket directory (-mysql-backend-socket) and runs as its mysql user (uid 999 in the official images). IAM users must exist in MySQL.

### Added

* **proxy:** log MySQL IAM sessions in as their own user, with no backend password ([#80](https://github.com/blairham/localiam/issues/80)) ([b224676](https://github.com/blairham/localiam/commit/b2246761d95102f2db9d3b744e55d3f42e0a7e00))
* **proxy:** serve MySQL clients a certificate from a file, with its renewals ([#79](https://github.com/blairham/localiam/issues/79)) ([d583eff](https://github.com/blairham/localiam/commit/d583eff1c50145bb7788e86cf6597fe72af5e93d))


### Fixed

* **server:** keep request-derived text from breaking a log line ([#77](https://github.com/blairham/localiam/issues/77)) ([02c1e8a](https://github.com/blairham/localiam/commit/02c1e8a60d762aca46b25c6fe16bb2b45756fbe2))

## [0.1.0](https://github.com/blairham/localiam/compare/v0.0.8...v0.1.0) (2026-12-17)


### Added

* **server:** bind sessions to a service without a static key for it ([#74](https://github.com/blairham/localiam/issues/74)) ([074438a](https://github.com/blairham/localiam/commit/074438a81df3d4a129d94d4c3d71d0028c63ca9f))

## [0.0.8] - 2026-12-17

### Added

- `localiam server -reload-interval`: re-read `-principals`, `-specs` and
  `-session-key-file` on that period and take a change up without a restart
  (registered principals are kept; a change that does not parse is refused
  whole), and `GET /v1/config`, the SHA-256 of each file held, so whoever
  changed the files can tell when the server has them. For a Secret volume the
  kubelet updates in place. (#70, blairham/kind-aws#61)
- `Store.ReplacePreloaded` and `verify.ParsePrincipals`, `verify.ParseSessionKey`.
  (#70)

## [0.0.7] - 2026-12-17

### Added

- `localiam server -session-key-file -session-issuer`: credentials nobody
  registered verify when their session token is a session the key signed, in
  SeaweedFS's stateless STS session format (an HS256 JWT; the access key and
  secret are derived from its session id), so one signing key lets SeaweedFS's
  S3 gateway and localiam's verifiers and STS stand-in accept the same
  per-pod credentials with nothing registered. The token's `role`, `snam`,
  `svc` and `exp` are the principal's ARN, session name, service and
  expiration. A session is bound to its service: it verifies only while the
  server holds a principal of that service, so removing the service's
  principal ends its sessions at once. Preloaded and registered principals
  are unchanged. (#68)
- `verify.SessionKey`, `Store.SetSessionKey` and `Store.Resolve`. (#68)

## [0.0.6] - 2026-12-17

### Added

- `localiam server -sts-listen`: an STS stand-in that answers
  `GetCallerIdentity` for the principals the server holds, verifying the
  call's header-signed SigV4 request, in AWS's response and error shapes
  (`InvalidClientTokenId`, `SignatureDoesNotMatch`, `ExpiredToken`, ...).
  Every other action is `InvalidAction`. (#64)
- `-principals` accepts an optional `sessionName`, the role session an
  assumed-role ARN names. (#64)
- `verify.APICall`: verifies a header-signed SigV4 API call. (#64)

## [0.0.5] - 2026-12-17

### Added

- `localiam proxy -mysql-listen`: a MySQL proxy that verifies RDS IAM tokens
  sent through `mysql_clear_password`, over TLS only, and refuses a bad one
  with MySQL's access-denied error (1045). It logs in to the backend with
  the store's own credentials (`-mysql-backend-user`,
  `LOCALIAM_MYSQL_BACKEND_PASSWORD`). (#55)
- `localiam proxy -mysql-backend-user-password-login`: the MySQL proxy's
  backend user may log in with its password, as an RDS master user does on
  the same endpoint once IAM auth is on, so setup (creating the IAM users)
  works through the proxy. Every other user still needs a token. (#60)

### Security

- Built with Go 1.27.5, which fixes GO-2026-7049, GO-2026-7051 and
  GO-2026-7052 in the standard library's `net/http` and HTTP/2. (#58)
- Built with Go 1.26.9, which fixes GO-2026-6603 to GO-2026-6617 in the
  standard library's HTTP/2 and TLS. (#13)

### Changed

- CI and release run blairham/.github's shared workflows. Release signatures
  and provenance now carry the shared workflow's identity
  (`blairham/.github/.github/workflows/go-release.yml`); `SECURITY.md` shows
  the new verify commands, and how to verify v0.0.4 and earlier. (#13)
- The provenance bundle attached to a release is named
  `localiam-<tag>.intoto.jsonl` (was `localiam.intoto.jsonl`), and the image
  now carries SLSA build provenance too. (#13)
- Release notes come from this file instead of a generated commit list. (#13)

## [0.0.4] - 2026-10-05

### Fixed

- SigV4 verification accepts a fractional `X-Amz-Expires`, rounded down.
  (#11)

## [0.0.3] - 2026-10-03

### Breaking

- **`-open-registration` is removed.** `localiam server` now always requires
  `-token`; there is no mode that accepts credential registrations without
  one. On a laptop pass any value (`-token dev`) and the same value to the
  agent's `-register-token`. The Helm chart already generates a random token,
  so chart installs need no change. (#10)

### Security

- The registration endpoint and the session-token check now compare tokens in
  constant time, as the agent and the debug shell already did. (#9)

### Changed

- The Kafka proxy names the request type `api` rather than `apiKey` in its
  logs. (#7)

## [0.0.2] - 2026-10-03

### Added

- SLSA build provenance for every release archive. (#6)

## [0.0.1] - 2026-10-02

### Added

- The Kafka proxy enforces per-topic, group and transactional-id policy. (#5)
- `checksums.txt` and the images are signed with keyless cosign. (#3)

## [0.0.0] - 2026-09-30

First release.

[0.0.8]: https://github.com/blairham/localiam/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/blairham/localiam/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/blairham/localiam/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/blairham/localiam/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/blairham/localiam/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/blairham/localiam/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/blairham/localiam/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/blairham/localiam/compare/v0.0.0...v0.0.1
[0.0.0]: https://github.com/blairham/localiam/releases/tag/v0.0.0
