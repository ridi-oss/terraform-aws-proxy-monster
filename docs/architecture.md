# Architecture

What one `module "proxy_monster"` creates, what it expects the caller to bring,
and what stays a manual step.

## Topology

![proxy-monster on AWS](architecture.svg)

A query goes pmon → NLB → `proxy-<datasource>`, which asks the control plane (back through the NLB on :9090) to
Decide each statement, then runs it on the target DB as the account the
bootstrap Lambda provisioned, masking results inline.

Both load balancers are internal. The console and the wire endpoints are reached
from inside the VPC or over peering / transit / VPN; `console_extra_ingress_cidrs`
admits callers outside the VPC CIDR.

## Components

| File | Creates |
|---|---|
| `ecs.tf` | ECS cluster; services `control-plane`, `web`, `auditmon`, `proxy-<ds>` per entry of `datasources`, and `<name>-tailscale` when `tailscale` is set |
| `alb.tf` | Console ALB, HTTPS listener on an existing ACM cert, HTTP→HTTPS redirect |
| `nlb.tf` | Internal NLB: control-plane HTTP/gRPC, one listener per datasource wire port, and web when `tailnet` is set |
| `edge.tf` + `edge/` | With `tailscale.edge`: a second internal NLB that admits only the Tailscale host (plus one listener per wire port with `edge.wire`), the Caddyfile for its sidecar, and the restart schedule |
| `aurora.tf` | Aurora Serverless v2 PostgreSQL for the control-plane store |
| `s3.tf` | Audit export bucket with Object Lock (`audit_lock_mode`, `audit_retention_days`) |
| `kms.tf` | Keys: audit signer, target credentials, one `rds-admin/<alias>` per target account |
| `secrets.tf` | Secrets Manager entries (generated or empty shells, see below) |
| `bootstrap.tf` + `bootstrap/` | Python Lambda that provisions the proxy's DB account on each target; seal-audit log, metric, and alarm |
| `modules/bootstrap-reader` | IAM role applied in each target account; lets the Lambda read RDS-managed master secrets |

## Inputs the caller brings

- Network: `vpc_id`, `vpc_cidr`, `private_subnets`, `database_subnets`. The
  module creates no VPC. Subnets are looked up with `for_each`, so a VPC created
  in the same root must exist before the first plan of this module (one
  `-target` apply).
- Console: `console_hostname` and an **ISSUED** ACM certificate in the region
  (looked up by primary domain; `console_cert_domain` overrides). The DNS record
  pointing `console_hostname` at the `console_alb_dns_name` output is the caller's.
- Images: `images` — one URI per component. Public images are on
  `public.ecr.aws/w1t1s2q1/pm-*`.
- Identity: `oidc` (issuer, client id, `group_map`, optional `user_attributes`
  for id_token claims policies read, e.g. `manager:User`). `null` runs the console
  auth-disabled; use only for a first boot.
- Targets: `datasources` and, for credentials the module provisions,
  `target_credential_groups`. An `athena` datasource has no target DB or
  credentials secret: its proxy's task role queries Athena in this account,
  scoped to one workgroup, catalog, and set of S3 prefixes.
  `athena.denied_glue_resources` denies sensitive Glue databases and tables, so
  Athena cannot plan a query on them; their S3 objects stay readable under
  `data_prefixes`, and a table deny does not hide the table from
  `ListTableMetadata`. The proxy reads every database's tables at boot and
  fails its catalog on the first error, so a database deny stops every query.
  The deny lives in its own managed policies, at most 40 resources each and
  attached to the proxy's task role, so a long list stays under the
  6,144-character managed policy limit.
  `athena.lake_formation` adds the
  `lakeformation:GetDataAccess` that Lake Formation-registered locations need,
  and Lake Formation then decides what those locations expose, even outside
  `data_prefixes`.
  A `bigquery` datasource has no target DB or secret either: its proxy runs
  jobs in one project and location and calls Google as one service account
  through workload identity federation, signed with its task role. The module
  writes the credential configuration (no secret in it) beside the wire TLS
  files and names the task role `<name>-proxy-<key>-task`; the
  `bigquery_aws_roles` output is the `attribute.aws_role` the provider must
  admit. A role name can be recreated after the role is deleted, so after the
  first apply also pin the role's unique ID (`bigquery_aws_role_ids`) in the
  provider's attribute condition, ORing one clause per datasource on the same
  provider: `(attribute.aws_role == '<arn>' &&
  assertion.userid.startsWith('<id>:'))`. The role name stays within 55
  characters, because Google maps the assumed-role ARN with its 32-character
  ECS task ID session to `google.subject`, which holds at most 127. Changing
  `name` replaces the role and its ID, so update the condition with it.
  The task role trusts every ECS task in the account and region: restrict
  `iam:PassRole` on it, or a task of someone else's reads BigQuery as the
  service account without the proxy. The proxy needs outbound HTTPS to
  `sts`, `iamcredentials`, `bigquery`, and `bigquerystorage` on
  `googleapis.com`, so a subnet with only AWS VPC endpoints cannot serve it.
  The service account's grants bound what the datasource reads. It needs
  proxy server 0.1.46 or later, which signs the exchange with the ECS task
  role. Images before 0.1.44 have no bigquery engine and refuse it at startup;
  0.1.44 and 0.1.45 look for the credentials on EC2 instance metadata and fail
  at the first query, not at startup. Domain-scoped projects
  (`example.com:analytics`) are not supported.
  An athena or bigquery proxy keeps its enforcement contexts in memory, so a
  task replacement drops them: a job started before an image or configuration
  change can no longer be read through the proxy, and its caller reruns it.
- Naming: `instance.name` is the MCP install name (`pmon-<name>`); unset, it is
  the first label of `console_hostname`.
- Apply role: `target_credentials_key_admin_role_arns` and
  `rds_admin_key_enabler_role_arns` must name the role that runs `terraform apply`,
  or the KMS key policies refuse it.
- Tailnet console (optional): `tailscale` runs one keyless Tailscale node that
  advertises a Tailscale Service and forwards 80/443 to the console ALB. Before
  the first apply:
  - Enable IAM outbound web identity federation in the account.
  - In the tailnet, define the Service, let the tag own and auto-approve it, and
    create a federated identity whose issuer is the account's
    `https://<id>.tokens.sts.global.api.aws` URL, whose subject is the
    `tailscale_task_role_arn` output, and whose scopes allow `auth_keys` with
    that tag. Its id is `tailscale.client_id`.

  The console records the node's private address as `requester_ip` for clients
  that arrive this way.
- Tailnet client address (optional): `tailscale.edge` keeps each client's own
  address instead.

  ```
  client ─▶ Service VIP ─▶ tailscale ─(PROXY v2)─▶ caddy :8443 ─▶ edge NLB ─▶ control-plane :8080 / web :41300
  ```

  - The node forwards 80 and 443 to a Caddy sidecar with a PROXY v2 header.
    Caddy terminates TLS and sets `X-Forwarded-For` to the client, discarding any
    value the client sent.
  - Caddy routes the same paths the console ALB does through a dedicated NLB
    whose security group admits only the node. The console ALB is not on this
    path: it would append its own address to `X-Forwarded-For`, and the
    control plane trusts only the rightmost entry.
  - `certificate_arn` is an ACM certificate for `console_hostname` requested with
    export enabled. On every task start a `cli_image` container exports it and an
    `openssl_image` container decrypts the key, so the key lives only on the
    task's volume.
    `redeploy_schedule` restarts the task to pick up a renewed certificate.
- Wire client address (optional): `tailscale.edge.wire` carries each enabled
  datasource's wire port on the same Service.

  ```
  client ─▶ Service VIP :<wire_port> ─▶ tailscale ─(PROXY v2)─▶ edge NLB :<wire_port> ─▶ proxy :16033
  ```

  - The proxy opens `PM_PROXY_PROTOCOL_PORT` 16033 beside its wire port and
    takes the client address from the PROXY header there. `PM_TRUSTED_PROXIES`
    is the edge NLB's own private addresses, one per subnet, so a task that an
    extra security group lets reach 16033 still cannot forge a header. The
    module's own rule admits 16033 only from the edge NLB, which admits only the
    node.
  - The edge target groups health-check the plain wire port: a trusted peer
    that sends no header holds a connection slot until the header times out.
  - `PM_ADVERTISE_ADDR` still names the internal NLB, so pmon takes this path
    only where that name resolves to the Service VIP. The Service must expose
    every wire port.
- Tailnet from the control plane (optional): `tailnet` has the control plane
  join the tailnet itself, with no Tailscale task, sidecar or edge NLB.

  ```
  client ─▶ Service VIP ─▶ control-plane :443 ─▶ control plane, or internal NLB ─▶ web :41300
  ```

  - The control plane joins as `pmon-<instance name>` and hosts
    `tailnet.service_name` on 443 and 80. The tailnet client's address is the
    `requester_ip`.
  - TLS uses the ISSUED certificate whose primary domain is `console_hostname`,
    looked up as the ALB's is. It must have been requested with export enabled:
    the control plane exports it at start and daily. Set `console_cert_domain`
    to `console_hostname` to serve the same certificate on the ALB.
  - It logs in through its own federated identity, set up like the one above but
    with the `control_plane_task_role_arn` output as its subject; its id is
    `tailnet.client_id`. It can host the same Service as `tailscale` while
    clients move over.

## Secrets

| Secret | Filled by |
|---|---|
| `db-master`, `session-secret`, `result-key`, `grpc-token` | Generated by the module |
| `oidc-client-secret` | Operator, from the IdP app |
| `wire-tls` | Operator, using the `wire_tls_issuance` output after the first apply |
| `target-credentials/<ds>` (MySQL, PostgreSQL) | Bootstrap Lambda when the datasource has a `credential_group`; operator otherwise |
| `master-credentials/<id>` | Operator, for external (non-RDS) credential groups |
| `slack`, `alert-slack-webhook`, `github-app-key` (not with `github.kms_key_arn`) | Operator, optional |

A task that reads a hand-filled secret does not start until it is filled. To fill
one before anything reads it, apply with `enabled = false` on its input
(`github`, `slack`, `auditmon_slack_alerts`, or a `datasources` entry), fill the
secret, then apply again without it. A datasource left disabled also gets no
proxy, so the first apply can create the NLB that `wire-tls` names.

## Target credential bootstrap

For an RDS-backed `target_credential_groups` entry:

1. The target cluster sets `manage_master_user_password = true` and
   `master_user_secret_kms_key_id = rds_admin_key_arns[<alias>]`. RDS cannot
   re-key an already managed secret: turn managed credentials off, then on with
   the key.
2. `modules/bootstrap-reader` is applied in the target account.
3. On apply, the Lambda assumes the reader role, reads the master secret,
   creates or updates the proxy's account with the group's `schemas` and
   `privileges`, and writes the credential into each datasource's secret,
   encrypted with the target-credentials key. The master password never enters
   Terraform state.

The Lambda takes one event per group. `action` defaults to `provision`, and an
unknown `action` is refused:

- `{"group": "<name>"}` or `{"action": "provision", "group": "<name>"}`:
  creates the account if needed, sets a new password, re-applies the grants,
  writes the password into each datasource's secret, and redeploys the
  group's running proxies. Every wire client of the group reconnects.
- `{"action": "grants", "group": "<name>"}`: issues the group's grants again,
  including a fresh `drop_tables` expansion, and revokes nothing. A grant that
  drifted away comes back, and a grant beyond the configuration stays. Live
  connections see no gap. It keeps the password, writes no secret, and restarts
  nothing: the response carries `"password_rotated": false`, empty
  `secrets_written` and `services_restarted`, and `grants_added` listing what
  the call restored. On PostgreSQL that covers table, sequence, schema,
  database, and default privileges and the inherited role membership; on MySQL
  it covers schema, table, global, and routine privileges.
  A role attribute such as `NOLOGIN` is left as it is, so `grants` does not
  unlock a disabled account. Without `postgres_role`, an extra PostgreSQL role
  attribute or membership stays too. With `postgres_role`, `grants` runs the
  same checks as `provision` first, and refuses an account that holds a
  privileged attribute or a membership other than `postgres_role`, without
  changing anything. The account must already exist; otherwise the
  call fails, and the first run has to be `provision`. To drop a privilege
  removed from the configuration, run `provision`, which resets the account
  before granting.
- `{"action": "list-users"}`, optionally with `group`: reports the accounts
  each target holds and writes nothing.
- `{"action": "inspect-postgres-roles", "group": "<name>"}`: reports a
  PostgreSQL target's roles and memberships in a read-only transaction.

When the cluster and the credential group live in the same root,
`rds_identifier` must be a literal: the KMS key this module creates encrypts
the cluster's master secret, so a reference closes a cycle.

## Naming

`name` (default `proxy-monster`) prefixes every resource. The bootstrap role
names are literal (`<name>-bootstrap`, `<name>-bootstrap-reader`) because KMS
and trust policies match them as strings. Two stacks in one account need
different `name`s.

## Not in this module

VPC, DNS zone and record, ACM certificate, IdP application, target databases,
`pmon` client distribution. `examples/` shows each wired in.
