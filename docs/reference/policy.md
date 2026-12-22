# Policy: service specs

`localiam server -specs <dir>` loads one YAML file per service and enforces the
AWS permissions it grants. Without `-specs` the server authenticates every
token but authorizes nothing, and says so in its first log line.

The model is deliberately small: it answers the questions the three data planes
actually ask, not general IAM. See [the architecture doc](../architecture/iam-auth.md#policy)
for why.

## File format

**The service name is the file name**: `specs/api.yaml` is the spec for the
workload an agent issued credentials to with `-service api`. A `name:` key is
allowed for readability and ignored.

```yaml
# specs/worker.yaml
podIdentity:
  permissions:
    elastiCache: true          # may authenticate to Redis
    rds:
      dbUser: worker_app       # may connect to Postgres or MySQL as this user; "*" = any
      dbUsers: [worker_admin]  # and as these, for a role granted several
    msk:
      cluster: true            # may open an MSK connection at all
      topics: [events]         # read + write
      readTopics: [requests]
      writeTopics: [events-processed]
      adminTopics: [scratch-*] # write, and create, delete and alter the topic
      groups: [worker-*]       # consumer groups
      transactionalIds: [worker-txn-*]
```

| Field | Type | Meaning |
|---|---|---|
| `podIdentity.permissions` | map | **Absent means unrestricted** — see below. |
| `…elastiCache` | bool | May authenticate to Redis (`elasticache:Connect`). |
| `…elastiCacheUsers` | list | Narrows `elastiCache` to these ElastiCache users (patterns), as a grant naming user ARNs does. Empty or absent: any user. Without `elastiCache` it grants nothing. |
| `…rds.dbUser` | string | The database user the service may connect as. `"*"` means any. Empty or absent means none. |
| `…rds.dbUsers` | list | More users the service may connect as, beside `dbUser`, for a role whose `rds-db:connect` names several. `"*"` means any. |
| `…rds.database` | string | Accepted, **not enforced** — database grants live in Postgres itself. |
| `…msk.cluster` | bool | May open an MSK connection (`kafka-cluster:Connect`). |
| `…msk.topics` | list | Read **and** write. |
| `…msk.readTopics` | list | Read (`DescribeTopic` + `ReadData`). |
| `…msk.writeTopics` | list | Write (`DescribeTopic` + `WriteData`). |
| `…msk.adminTopics` | list | Write, and admin on the topic: create, delete, add partitions, delete records, alter and describe its config. `topics` and `writeTopics` do not grant admin. |
| `…msk.configReadTopics` | list | Describe the topic's config (`DescribeConfigs`). |
| `…msk.groups` | list | Consumer groups (`DescribeGroup` / `AlterGroup`). |
| `…msk.transactionalIds` | list | Transactional ids — a transactional producer needs these explicitly; `cluster` does not cover `InitTransactions`. |

### Patterns

A name matches a pattern exactly, or by prefix when the pattern **ends** in
`*`: `api-*` matches `api-consumers-1` and `api-`, not `api`. `*` alone matches
everything. There is no other wildcard — not `?`, not `*` in the middle, not
regular expressions — and matching is case-sensitive, as IAM's is.

## Two rules that surprise people

**1. No `permissions` block means everything is allowed.** A service with
`podIdentity: {}` (or no `podIdentity` at all) runs on a shared role that
grants everything, so localiam allows everything rather than failing services
that work when deployed.

**2. Declaring *any* permissions block replaces that, it does not add to it.**
The moment a spec has `permissions:`, only what it lists survives. Add an
`msk:` block to a service that used to rely on the shared role for Postgres, and
it can no longer connect to Postgres — deployed, that fails hours later when
pods restart; with localiam it fails immediately. This is the case the policy
model exists to catch.

## What is enforced where

| Store | Checked at connect, by `/v1/verify` | Per-operation |
|---|---|---|
| Redis | `elastiCache`, and `elastiCacheUsers` names the user in the login | the backend's ACL for that user, untouched |
| Postgres, MySQL | `rds.dbUser` or `rds.dbUsers` names the user in the login | the database's `GRANT`s, untouched; the MySQL session is that user's |
| Kafka | `msk.cluster` | every topic, group and transactional id, checked by the Kafka proxy — see below |

A token that verifies but whose service has no spec gets
`localiam: no service spec for "<service>"`; one whose spec does not permit the
connection gets `localiam: <service> is authenticated but not permitted`.

### Kafka, per operation

After SASL, the Kafka proxy checks every request that touches a topic, group
or transactional id, through [`POST /v1/authorize`](http-api.md#post-v1authorize)
(or the server in-process, for proxies `localiam server` hosts):

| Request | Needs | Denied with |
|---|---|---|
| Produce | `WriteData` on every topic (`topics`, `writeTopics`, `adminTopics`) | `TOPIC_AUTHORIZATION_FAILED` (29) |
| Fetch | `ReadData` on every topic (`topics`, `readTopics`) | `TOPIC_AUTHORIZATION_FAILED` (29) |
| Metadata | `DescribeTopic` on each topic (any grant on it); auto-creation also `CreateTopic` | an all-topics answer leaves the topic out; a topic named is answered 29 with no partitions |
| FindCoordinator, group | `Group` (`groups`) | `GROUP_AUTHORIZATION_FAILED` (30) |
| FindCoordinator, transaction | `TransactionalId` (`transactionalIds`) | `TRANSACTIONAL_ID_AUTHORIZATION_FAILED` (53) |
| CreateTopics | `CreateTopic` on every topic (`adminTopics`) | `TOPIC_AUTHORIZATION_FAILED` (29) |
| DeleteTopics, DeleteRecords | `DeleteTopic` on every topic (`adminTopics`) | `TOPIC_AUTHORIZATION_FAILED` (29) |
| CreatePartitions | `AlterTopic` on every topic (`adminTopics`) | `TOPIC_AUTHORIZATION_FAILED` (29) |
| AlterConfigs, IncrementalAlterConfigs | a topic: `AlterTopic` (`adminTopics`); a broker: `AlterCluster` | 29 for a topic, `CLUSTER_AUTHORIZATION_FAILED` (31) for a broker |
| DescribeConfigs | a topic: `DescribeTopicDynamicConfiguration` (`configReadTopics`, `adminTopics`); a broker: `DescribeClusterDynamicConfiguration` | 29 / 31, as above |
| any other API outside the data plane (ACLs, quotas, reassignments, ...) | `AlterCluster` | the connection is closed |

Every group and transaction operation starts with FindCoordinator, so that one
check covers joins, offset commits and transactional producers. A denial is
answered by the proxy itself, in order with the broker's other responses, so
the client reports the missing grant by name; the server log names the
service, action and resource.

Metadata is answered as MSK answers it: the broker's reply is filtered to the
topics the service may describe, and a request that asks the broker to
auto-create topics has that flag cleared unless the service may create every
topic it names. A topic whose creation was refused that way comes back 29
rather than as missing.

The data plane passes unchecked: produce and fetch (checked above),
ListOffsets, the group protocol after FindCoordinator, the transaction
protocol, DescribeCluster and client telemetry. The cluster-level grants have
no spec field, so only a service on the shared role (no `permissions`) may
alter a broker or call the cluster APIs; with a `permissions` block they are
refused, as on MSK a role must name them. An API the proxy does not decode has
no response it could deny with, so it closes the connection: a client reports
it as a broken connection rather than error 31, louder than MSK and never
quieter.

Two things to know:

- **One denied topic refuses the whole request.** A Produce or Fetch that
  names an allowed and a denied topic gets error 29 for every topic in it,
  because splitting a request between broker and proxy would mean re-encoding
  both. A service only meets this when it already touches a topic its spec
  does not grant.
- **Clients are held to classic protocol versions** for the requests the proxy
  decodes (Produce v8, Fetch v11, FindCoordinator v2, Metadata v8, CreateTopics v4,
  DeleteTopics v3, DeleteRecords v1, CreatePartitions v1, DescribeConfigs v3,
  AlterConfigs v1, IncrementalAlterConfigs v0 — the last before Kafka's
  "flexible" encoding), via the ApiVersions reply. A request above its cap
  closes the connection. Holding Produce below v12 also holds the
  `transaction.version` feature at 1 in the same reply: at 2 a client skips
  `AddPartitionsToTxn`, which only Produce v12 makes unnecessary, and its
  transactional produces would fail with `INVALID_TXN_STATE`. Every current client and
  broker supports them.
