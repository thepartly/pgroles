# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **`pgroles diff` and `apply --dry-run` end their SQL with a newline.** In a terminal, the last statement used to appear after the plan summary.

## [0.19.0] - 2026-12-30

### Upgrade notes

- **Every operator process that manages a database must act as the same role there.** Otherwise they may not exclude each other. This affects separate installs that share a database and Deployments patched to run several replicas. Use the same login, or set the same `connection.params.setRole` on every policy for the database. A single replica needs no change. Do not run this version beside an older one. See [Upgrading the operator](https://thepartly.github.io/pgroles/docs/operator-upgrades/).
- **Some policies stop applying until a column grant is resolved.** pgroles no longer applies a plan whose table-level revoke would also remove a column grant that it does not manage. The policy reports `ExecutorAuthority` with `ColumnGrantOverlap` in the message. Run `pgroles diff` with the new version first and look for `ColumnGrantOverlap`.

### Security

- **The reconcile lock now yields only to other pgroles sessions.** Before, any session holding the lock counted. The operator now checks which login holds the lock, waits only for sessions that can act as its database role, and logs a warning about any other holder. If its own login loses that role during an apply, it rolls back with the reason `LockStandingLost`. Affects pgroles-operator through 0.18.2.
- **Added an opt-in allowlist of database hosts, `PGROLES_ALLOWED_HOSTS`.** A `PostgresPolicy` names the host the operator connects to and sends a credential to. Set the variable to a comma-separated list and the operator refuses any other host, with the reason `HostNotAllowed`. While it is set, connection URLs that use `hostaddr` or a Unix socket are refused too. Leave it unset and nothing changes. A value that names no host stops the operator from starting. See [Restricting which hosts the operator connects to](https://thepartly.github.io/pgroles/docs/operator-operations/#restricting-which-hosts-the-operator-connects-to).

### Fixed

- Order revokes using each grant's `WITH GRANT OPTION` flag, including on databases, foreign tables, servers and wrappers. Reciprocal grants and privileges delegated in opposite directions can now be removed in one apply. Grantors keep shared schema `USAGE` until their object revokes run.
- Block relation revokes that would also remove unmanaged column grants. `diff` reports `ColumnGrantOverlap` with the grantor, grantee, privilege and an example column. The CLI and operator stop before applying the plan.
- Show explicit grant and default privilege revocations in the additive policy view of `pgroles ui`, including the schema name for schema revokes.

## [0.18.2] - 2026-12-28

### Security

- **The operator's logs no longer quote parts of a connection URL.** An unsupported `sslmode` in a connection-URL Secret was logged with its value when an `EphemeralAccessRequest` was resolved, and the database driver logged any URL parameter it did not recognise with its value. The operator now logs only that the URL is invalid, or that it has a parameter that is ignored. Logs and span events exported over OTLP carried the same text. If any of these are widely readable, check them for such values. Affects pgroles-operator through 0.18.1. (CWE-532)

## [0.18.1] - 2026-12-28

### Upgrade notes

- **The operator now exports traces wherever `OTEL_EXPORTER_OTLP_ENDPOINT` is set.** Set `OTEL_TRACES_EXPORTER=none` if your Collector has no traces pipeline. With the Helm chart's default `RUST_LOG`, traces include the SQL pgroles runs, with passwords redacted.
- **Some operator log lines changed.** A failed reconcile was logged two to four times and is now one `reconcile failed` line at `ERROR`. Waiting for a database lock, or for temporary access to be revoked, is `reconcile deferred` at `INFO` and no longer an error. The requeue lines are at `INFO` and leave out the error. Check any alert that matches the old lines.

### Added

- **The operator traces each reconcile,** with a span for every phase from connecting to executing the plan. See [Monitoring the operator](https://thepartly.github.io/pgroles/docs/operator-monitoring/).
- **Every line the operator logs during a reconcile names its object,** in a `reconcile` key, along with its `target` and trace. Before, lines such as `requeue with jitter` or `plan executed successfully` did not say which policy they were for.
- The operator logs the outcome and duration of each policy reconcile, and which statement failed when an apply is rolled back.
- **The operator raises a Warning Event (`ReconcileLockContention`) when a reconcile has been blocked on its advisory lock for over a minute,** naming the session currently holding the lock by pid and role. Brief contention during normal multi-replica operation, and a lock held by the operator's own replicas, stay silent.

### Security

- **Pinned `search_path` on every connection pgroles opens.** The operator and CLI run catalog introspection with unqualified operators and helpers; without a pinned `search_path` a role that can create objects in a schema on the session path could plant a look-alike that then ran inside pgroles' privileged session, escalating its own privileges. All connections now pin `pg_catalog, pg_temp` (the operator keeps its optional `SET ROLE`, pinning afterwards). A routine grant generated before this change can name a `public` argument type without its schema (`area(rvshape, integer)`), use a built-in alias such as `int`, or name an overload by its bare public type, none of which resolve under the pinned path; such a signature is recovered by retrying the lookup once with `public` on the path for a single `to_regprocedure` statement (in a transaction, no user operators, `pg_catalog` first), so an upgrade neither stops managing nor silently skips revoking it. A type from a schema the fixed retry path does not include (for example `extensions`) must still be named with its schema. Affects pgroles-operator and pgroles-cli through 0.18.0. (CWE-426)
- **Kept Secret-derived connection values out of policy status, Events and logs.** Connection details such as the host, port, database name, username or `sslMode` can be resolved from a Secret that the policy author cannot read. A value that failed validation, and the database connection errors that can quote one, could reach `status.conditions` — and, with tracing enabled, operator logs and exported spans — where a reader without access to that Secret could see it. These paths now carry only the field name or the database SQLSTATE. Two log-only cases for connection-URL Secrets remained and are fixed in 0.18.2. Upgrading does not remove values already written: they may remain in `status.conditions` and `status.last_error`, in Events, in stored logs and in etcd backups, so rotate any Secret that could have been exposed. Affects pgroles-operator through 0.18.0. (CWE-209, CWE-532)
- **Password verifiers no longer reach the log.** pgroles redacts them in its own log lines, but sqlx also logged the full `ALTER ROLE ... PASSWORD` statement: at `DEBUG`, and at the default level when it took longer than a second, for example while waiting for a lock. This affected the operator, `pgroles apply` and, for the operator, logs exported through OTLP. From 0.4.0 the logged value was a SCRAM-SHA-256 verifier, not the password itself, but it allows offline guessing. In 0.2.0 and 0.3.0 it was the password in cleartext. If your logs or saved `pgroles apply` output are widely readable, search them for `SCRAM-SHA-256$`, and for `ALTER ROLE` lines containing `PASSWORD` if you ran 0.2.0 or 0.3.0, and rotate the passwords you find. Affects pgroles-operator and pgroles-cli from 0.2.0 through 0.18.0. (CWE-532)
- **Built the operator's connection URL from validated parts.** When a connection is given as individual params, the resolved host is rejected if it contains characters that are not valid in a URL authority, the port is parsed as a number, and the username and database name are percent-encoded. The connect path trims a host, database name or username resolved from a Secret, so a value with a trailing newline still connects. The target fingerprint that binds temporary access to its database is left untrimmed, matching earlier releases, so a grant resolved before this change still matches its target and is revoked at expiry.
- **Bounded operator database work with `lock_timeout` and `statement_timeout`.** The operator sets `lock_timeout` (30s) and `statement_timeout` (300s) on every connection, so a single statement blocked on a lock can no longer stall a policy's reconcile indefinitely.
- **The generated wildcard `REVOKE` SQL is safe to run under any PostgreSQL client.** pgroles wraps a wildcard `REVOKE ... ON ALL` in a PL/pgSQL `DO` block; the dollar-quote tag for that block is now chosen so it cannot occur in the block body, keeping schema and role names contained within their string literals rather than able to terminate the block. Emitted SQL and approval digests are unchanged for names that do not contain the tag. Affects pgroles-core through 0.18.0. (CWE-116)

## [0.18.0] - 2026-12-24

### Highlights

- **See and review access in a browser or terminal.** `pgroles ui` shows plans, temporary access and who can reach what, and `kubectl pgroles` reviews and decides plans. (#293, #294, #297, #300)
- **Check effective access.** `pgroles access` answers who can use an object, and `diff`, `apply` and the operator report undeclared roles that hold access. (#292)
- **Manage foreign tables, servers and wrappers.** (#298)
- **Policies that could never converge are rejected with a reason,** instead of granting and revoking in turn or planning the same change forever. (#277, #292, #296)
- **Generated passwords can no longer be chosen by a pre-created Secret.** (#288)

### Upgrade notes

- **Upgrade the CRDs, then the operator, then the reference admission policies.** See [Upgrading the operator](https://thepartly.github.io/pgroles/docs/operator-upgrades/) for the full list of changes to review.
- **Two changes can revoke access at the first reconcile.** Additive policies now enforce `ensure: absent`, and `authoritative` and `adopt` policies now see undeclared grants on types whose names start with an underscore. Preview plans first, and avoid `approval: auto` during the upgrade.
- **Some policies stop reconciling until they are corrected:** those that name an object of the wrong kind or that does not exist, or that grant to an undeclared role.

### Added

- **`diff` and `apply` now report roles outside the manifest that hold access in the schemas it manages.** pgroles only reads the privileges of declared roles, so a role deleted from the manifest, or created by hand, kept its access while `diff` said the database was in sync. Both commands now list each such role with its privileges on standard error. Their privileges are not revoked and exit codes are unchanged, so clusters with roles managed elsewhere keep working. To accept such a role, declare it with `external: true` and the access it should keep, or retire it. `pgroles diff --fail-on-undeclared` exits with 2 while any remain. The operator lists them in the new `UndeclaredAccess` condition, leaving out roles named by other policies on the same database; `Ready` is not affected.

- **`pgroles access` answers who can use an object, and `pgroles access --check` fails when the wrong login can.** PostgreSQL's own privilege functions give the answer, so it includes memberships, roles reachable with `SET ROLE`, ownership, `PUBLIC`, predefined roles, superusers and column grants that no manifest declares, with the route for each. Checks live in their own file and assert `only`, `required` or `denied` logins for an object. See [effective access checks](https://thepartly.github.io/pgroles/docs/effective-access/).

- **`pgroles ui` serves a local page to review plans and handle temporary access.** It shows each plan's changes and SQL, records approvals and denials, and lets people request, approve and end temporary access. It runs on `127.0.0.1`, uses the caller's kubeconfig, and adds nothing to the cluster, so RBAC, the CRD rules and the admission policies decide every write. A decision is only written to a plan that still has the digest shown on the page. `pgroles ui --demo` runs it on made-up data.

- **`kubectl pgroles` reviews and decides plans in a terminal.** `show` prints what approving would do, the digest and the SQL. `approve` and `deny` show the plan and ask. Without a terminal they need `--digest` with the digest that was reviewed, and apply only if the plan still has it. The plugin acts with the caller's kubeconfig, through the same checks as `pgroles ui`. It is installed with `pgroles-cli` and included in the release archives. (#295)

- **`pgroles ui` shows who has access to a database, and why.** With `--database-url`, a map shows what each login can do in each schema, now and after `SET ROLE`. It also shows who owns or can hand out access, through `ADMIN` or a grant option, and who gets access to a table created next, from default privileges. Functions, procedures, trigger functions and foreign servers have a view of their own, which points out `SECURITY DEFINER` functions that `PUBLIC` may call. It works without a cluster, and any role that may connect can read it. A review file can be opened instead. Each policy now has a detail view with everything it declares.

- **A requester without the `use` verb now gets a request with an outcome instead of a refused `create`.** The reference admission policy records whether the creator holds `use` on the access policy in the new `spec.entitlement` (`Entitled` or `Unentitled`) and admits the request; the controller decides what happens. `EphemeralAccessPolicy.spec.approval.unentitledRequesters` chooses: `Reject` (the default) ends the request in phase `Denied` with `Denied=True`, reason `RequesterNotEntitled`, without resolving anything, and `RequireApproval` resolves it and waits in `PendingApproval` for an approver who holds the new `approve-unentitled` verb and is not the requester. `status.approvalRequirement` (`NotRequired`, `Standard`, `Escalated`) records which decision a request needs, and an approval of an escalated request must attest it. A request naming a policy that does not exist is denied identically, so the response does not reveal which policies exist. (#289)

  New CRD rules back this on the API server itself: a resolved unentitled request is always `Escalated`, nothing that needs approval reaches `Applying` or `Active` without `Approved=True`, a requester cannot approve their own escalated request, and a decision is refused once the request is no longer `Pending`, `PendingApproval`, `Applying`, or `Active`.

- The controller keeps only its newest entitlement denials: 5 per requester and 200 per namespace by default, set with `EPHEMERAL_REQUEST_RETENTION_UNENTITLED` and `EPHEMERAL_REQUEST_RETENTION_UNENTITLED_CEILING`. Label a request `pgroles.io/keep=true` to exempt it. `pgroles.ephemeral_access.retention_deletions` counts deletions. No other request is deleted by the controller.

- The reference Kyverno profile gains a `ValidatingPolicy` admitting at most three open requests per unentitled requester in a namespace, a rule reserving the `pgroles.io/keep` label for holders of `manage`, and a `pgroles-ephemeral-access-escalation-approver` ClusterRole. `scripts/check-kyverno-operator-exemption.sh` now also checks the ephemeral policy.

- **Privileges on foreign tables, foreign servers and foreign-data wrappers can be managed**, with the object types `foreign_table`, `foreign_server` and `foreign_data_wrapper`. `pgroles generate` exports them. pgroles manages each kind only once a rule for a role names it (foreign tables per schema, servers and wrappers per database), so upgrading neither grants nor revokes anything on them. Until then `diff`, `apply` and the operator warn with `UnmanagedForeignGrant` about declared roles that hold such privileges. `type: table` with `name: "*"` still does not cover foreign tables. Apply the updated CRDs before using the new types in a `PostgresPolicy`.

- Policy bundles can enforce scope on memberships, database privileges and role claims. A fragment could add itself to another fragment's role or to a `pg_*` role, grant or revoke database privileges for any role and for `PUBLIC`, and satisfy the remaining checks by listing another fragment's role in `scope.roles`. Set `scope_enforcement: strict` in the bundle root to reject these; the default, `warn`, logs each one and composes as before. A later release will make `strict` the default. The new `scope.databases` lets one fragment manage a database's `PUBLIC` privileges. (#262)

### Changed

- **Additive mode now enforces explicit `ensure: absent` grants and default privileges.** It used to ignore them. Access the policy does not declare is still preserved, and membership removals, role retirement, ownership transfers and changes to existing roles are still left out. The CLI, bundles, explorer, operator and candidates behave the same. (#261, #301)

  **Upgrade notes:**
  - Before upgrading, review additive policies whose `AbsenceAssertionsIgnored` condition has reason `AdditiveModeNeverRevokes`, and preview their plans. Their absences will now revoke access.
  - A policy with `approval: auto` revokes on its first reconcile, before anyone sees the plan. Set it to `approval: manual` or `mode: observe` for the upgrade.
  - An absence for a privilege that someone else granted now blocks the plan. A revoke removes only grants whose grantor the executor can act as, so with separate executors preflight fails with `ForeignGrantorRevoke`, where the policy used to stay `Ready` with a warning. Drop the absence, or move it to the policy that makes the grant.
  - Once the privilege is gone, removing the rule does not bring it back. Keep the rule if later grants should be revoked too.

- The `AbsenceAssertionsIgnored` condition now covers only `exclusive: true` memberships, which additive mode still ignores. Its reason changes from `AdditiveModeNeverRevokes` to `AdditiveExclusiveMembershipsIgnored`; update alerts that select the old one. (#261, #301)

- The message for a plan with no changes is now `No changes needed. The roles this manifest declares match the database.` The `No changes needed` prefix is unchanged. Descriptions of `authoritative` and `adopt` mode no longer say that undeclared roles are dropped: only `retirements` ever were.

- **`pgroles candidate` and `pgroles reconcile` now default to the kubeconfig context's namespace**, as `kubectl` and `pgroles ui` do. They used `default` before. Pass `-n default` to keep that in scripts whose context names another namespace. (#295)
- With `shared.default_owner` set, a bundle fragment that only binds profiles to a schema no longer needs that schema's `owner` facet, as long as another fragment holds it. (#262)
- **Behaviour change under the reference admission policy:** creating a request without `use` succeeds, where it used to be refused. Anyone who can `create` requests in a namespace can therefore store one and read its status; with the default `Reject` it is denied by the controller and grants nothing. To keep refusing at admission, add the `ValidatingAdmissionPolicy` shown in the ephemeral access guide.
- A holder of `manage` may now record `Denied=True` with reason `RequesterNotEntitled` on a request without holding `approve`; the operator uses this for entitlement denials, and `status.decidedBy` is still stamped with the authenticated writer. That reason is reserved: recording it requires `manage`, so a reviewer's denial is never pruned as the controller's. Nothing waives the check for `Approved`. A `Denied` condition no longer needs a bundle attestation, so a request can be denied before it resolves.
- A status write that moves a request needing approval to `Applying` or `Active` without `Approved=True`, or that records a decision on a request already in a terminal phase, is now refused by the API server. Earlier releases accepted the write and the controller cancelled the request.

  **Upgrade order:** apply the CRDs, then the operator, then the admission policies. The updated admission policy writes `spec.entitlement`, which an older CRD prunes, and an older operator would treat an unentitled request as entitled. **Rolling back:** restore the previous admission policy first, and delete any request with `spec.entitlement: Unentitled` or `status.approvalRequirement: Escalated` before downgrading the operator or the CRDs.

### Security

- **A pre-existing Secret can no longer choose a generated password.** The operator used any Secret at a role's generated name, so anyone able to create Secrets in the policy's namespace could set the password of a `password.generate` role before the operator created it. The operator now records the UID of each generated Secret, in `status.generated_secret_uids` and the `pgroles.io/generated-secret-uids` annotation, before the password reaches PostgreSQL, and uses an existing Secret only when it is the recorded one. A commitment to the password, recorded just before the Secret is created, keeps a Secret left by a crash before its UID was recorded usable. Generated Secrets are now immutable and hold the password the approved plan was computed from. `password.secretRef` is unchanged.

  **Upgrade note:** a Secret the operator did not record now stops the policy with reason `UntrustedGeneratedSecret`. That covers Secrets restored from a backup or carried to a new cluster, kept with `--cascade=orphan`, or created ahead of time, which earlier releases adopted. Delete the Secret to generate and rotate a new password, or set `password.generate.adoptExistingSecret: true` on the role to keep its password. Generated Secrets from earlier releases stay trusted while `status.applied_password_source_versions` records their current version, and the first reconcile after the upgrade records their UIDs, so later metadata edits are safe; one edited before the upgrade must be deleted or adopted. Apply the updated CRDs: the new field and status map are otherwise pruned, so adoption is unavailable, and the annotation alone carries the record.

### Fixed

- Grants on foreign tables are no longer invisible. A rule that named a foreign table as `type: table` was applied and then planned again on every run, an `ensure: absent` rule for one planned nothing, and `pgroles generate` silently left such grants out. **Upgrade note:** a rule that names a foreign table must now say `type: foreign_table`.
- An object literally named `*` is no longer read as a wildcard. `pgroles generate` exported a grant on a table named `*` as one on every table in the schema, and revoking such a grant reached every table too. pgroles now stops with an error that names the schema when a declared role holds privileges on such an object, or a wildcard rule selects it.
- Plans no longer fail at `apply` when a role passed its access on. PostgreSQL refuses to revoke a privilege while a grant made with it exists, and pgroles revoked in name order, so a plan could fail with `dependent privileges exist` and roll back. Those grants are now revoked first, and `USAGE` on a schema only after the revokes that run as that role. Preflight reports the cases that no order solves, as `UnsatisfiableRevoke`: a dependent grant that the plan leaves in place, and an owner or other grantor without `USAGE` on the schema. This holds for every object type. Plans without such dependencies keep their order.

- A grant naming an object that does not exist, or exists as another kind, is now rejected before planning, with every such target in one message. A view declared as `type: table` was granted on one run and revoked on the next, so access came and went on every reconcile; a missing object was planned forever and failed at apply. The operator reports `InvalidObjectTarget` for a wrong kind and `MissingDatabaseObject` for a missing object or schema. An `ensure: absent` rule for a missing object stays satisfied. **Upgrade note:** a policy that names a view or a foreign table as a `table`, or an object a later migration creates now fails until the rule is corrected or the object exists; no part of it is applied meanwhile. In the CLI, a wildcard grant or default privilege in a schema that is neither present nor declared under `schemas:` also fails now; the operator already rejected it. `pgroles_inspect::fetch_existing_schemas` is removed. (#257)

- Validation now rejects a grant that names no schema, or no object, such as `object: {type: table, name: orders}`. pgroles rendered these against `public` but never matched them to live state, so they were re-planned on every run. In a bundle they also bypassed scope: a fragment scoped to one schema could grant on `public`. **Upgrade note:** a manifest or `PostgresPolicy` with such a grant now fails validation; add `schema: public`, or `name: public` for `type: schema`, to keep its effect. Check `public` for privileges an earlier release granted there by mistake, for example from `{type: schema, schema: app}`.

- Validation also rejects a complete target that could not converge: `schema` beside the `name` of a `schema` or `database` target, which was granted on one run and revoked on the next, and a wildcard on `type: type`, which rendered as `ON ALL TABLES IN SCHEMA`. **Upgrade note:** name the schema or database in `name` alone, and list each type.

- A type whose name starts with an underscore is no longer mistaken for a generated array type, so a grant on one stops being planned on every run. **Upgrade note:** undeclared grants on such types used to be invisible. `authoritative` and `adopt` mode now revoke them, so declare the ones to keep.

- Validation now rejects a grant or default privilege whose grantee is not `PUBLIC` and not declared under `roles:`. pgroles inspects privileges only for declared roles, so such a rule could never converge: a grant or default privilege was re-planned on every run, an `ensure: absent` rule planned nothing while the privilege stayed, and a grantee that did not exist failed partway through `apply`. The CLI, the operator, bundles and the docs explorer all report the error. In a bundle, a role declared in any fragment counts. **Upgrade note:** a manifest or `PostgresPolicy` that grants to an undeclared role now fails validation; declare the role, with `external: true` if another system manages it. (#276)

- Preflight now reads the edges `CREATE ROLE` gives the executor from what the server does, not from `createrole_self_grant`. On Google AlloyDB, an executor holding `alloydbsuperuser` gets no edges on roles it creates whatever the setting says, so a policy that created a role and declared default privileges for it passed preflight and then failed at apply with `permission denied to change default privileges`. Preflight now reports the missing authority. The probe that reads this, and how membership statements are attributed, now runs once per executor and server and is shared by planning, preflight and SQL rendering, instead of up to three times per plan. (#286)

- Memberships now converge on Google AlloyDB when the executor holds `alloydbsuperuser`. AlloyDB treats such an executor as a superuser for role management: `CREATE ROLE` gives it no ADMIN edge, and its membership grants are recorded as granted by the bootstrap superuser, which it can't name in `GRANTED BY`. A policy that created a role with the executor as an `admin: true` member applied once and then planned an ADMIN self-grant that preflight blocked on every reconcile; changing options on or removing any membership the executor had granted was blocked the same way, leaving the policy `Degraded`. pgroles now probes how the server records `CREATE ROLE` and `GRANT`, in a transaction it always rolls back, when a plan depends on it. On such a server it keeps ADMIN in the executor's grant and changes or revokes bootstrap-attributed memberships with plain statements. A policy already stuck on the ADMIN self-grant recovers on its next reconcile. (#284)

- Manifest validation now bounds the policy after profile expansion: at most 8192 roles, 65536 grants and 4096 default-privilege blocks, counting one-off entries and those generated by `schemas × profiles`. Each dimension was bounded, but their product was not, so a small manifest or `PostgresPolicyCandidate` could expand to millions of grants and exhaust the operator's memory. A manifest over these totals now fails validation instead. (#283)

## [0.17.0] - 2026-12-16

### Added

- `EphemeralAccessPolicy.spec.subjectMode: ExistingLogin` lets a request target a provider-managed PostgreSQL login outside the durable policy. The default remains `Declared`. Enforce requester-to-login mapping and clear unresolved requests before enabling this mode. **Drain active ExistingLogin grants before downgrading the controller.** (#279)

### Changed

- Unresolved requests in both subject modes now expire after `EPHEMERAL_ACCESS_MAX_PENDING_TTL` (default `1h`) from creation. Previously they retried indefinitely. The controller sets the phase to `Cancelled` with reason `ResolutionExpired`. (#279)

### Security

- Updated the locked version of `serde_json` to 1.0.157 to address RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. (#279)

## [0.16.0] - 2026-12-02

### Highlights

- **Conflict detection follows the database a policy reaches.** The operator compares policies by the database and server their connections actually reach, as the server reports them, across every namespace it watches. Policies conflict only where one can undo the other's work, so granting to a role, or naming a schema in a grant, no longer claims it. (#263, #265)
- **Executor memberships converge in one apply on PostgreSQL 16+.** pgroles grants a declared executor membership before the schemas, grants and default privileges that depend on it, and without the `ADMIN` option that `CREATE ROLE` already gave the creator. The authority preflight reports schema ownership changes the executor cannot make before the apply starts, so they no longer fail partway through. (#268, #270, #272)
- **Dependency and security refresh.** kube 5.2, k8s-openapi 0.29, sqlx 0.9, reqwest 0.13, OpenTelemetry 0.33 and Rust 1.100, resolving `RUSTSEC-2026-0600` and `RUSTSEC-2026-0592`. (#274)

### Upgrade notes

- **Apply the 0.16 CRDs before upgrading the controller.** `PostgresPolicy` adds `status.resolved_database_target`. Until the CRDs are updated, the API server prunes the field and conflict detection falls back to comparing connections, as in 0.15. Chart values are unchanged. See [Upgrading the operator](https://thepartly.github.io/pgroles/docs/operator-upgrades/). (#263)
- **Some policies newly report `ConflictingPolicy`.** Policies that reach one database or server through different Secrets or namespaces are now compared. If several policies declare one role, keep the full declaration in the policy that creates it and set `external: true` in the others. `status.owned_roles` now lists only the roles a policy manages. (#263, #265)
- **`inherit: false` executor memberships need `inherit: true` where the policy sets default privileges for that role.** The declared grant now runs first and replaces the inheriting edge `createrole_self_grant` gave the executor. (#268)
- **Azure workload identity trusts the OS certificate store.** Published images already ship a CA bundle. A CLI binary run on a host or container without `/etc/ssl/certs` needs a CA bundle installed to reach Microsoft Entra. (#274)
- **Building from source needs Rust 1.95 or newer.** (#274)

### Security

- Upgraded `kube` (`5.2.0`), `k8s-openapi` (`0.29.0`), `sqlx` (`0.9.1`), `reqwest` (`0.13.5`), `opentelemetry` (`0.33.1`), and transitive Rust/docs dependencies, resolving `RUSTSEC-2026-0600` (`kube-client`) and `RUSTSEC-2026-0592` (`url`). (#274)

### Changed

- Policy conflict detection separates the roles a policy manages from the roles it only grants to. Granting to a role, naming a schema in a grant, or adding a role as a member no longer claims it. Two policies conflict where one can undo the other's work, judged by what each inspects: an `adopt` or `authoritative` policy revokes a declared role's privileges only in the schemas it names, and removes members only from roles it creates or lists `exclusive`. The `ConflictingPolicy` message says which rule applied. `status.owned_roles` now lists only the roles a policy manages. (#265)
- Policies in `observe` mode and suspended policies no longer block other policies, since they cannot execute. They still report their own conflicts. (#265)
- Azure Entra Workload Identity HTTPS token exchange now verifies certificates against the host OS trust store (via `reqwest 0.13` / `rustls-platform-verifier`) instead of bundled Mozilla roots. Published `chainguard/static` images already ship a CA bundle, and corporate or custom system CAs are now trusted; minimal hosts or `scratch` containers without `/etc/ssl/certs` need a CA bundle installed when using Azure workload identity. (#274)
- Building from source now requires Rust 1.95 or newer (required by `kube` 5.2). (#274)

### Fixed

- A policy that creates a role and gives the executor `admin: true` membership in it no longer fails on PostgreSQL 16+ with "ADMIN option cannot be granted back to your own grantor". `CREATE ROLE` already gives a non-superuser creator ADMIN on the new role, so pgroles now grants the executor's membership without ADMIN. (#270)
- The operator now detects ownership conflicts between policies that reach the same database through different Secrets or from different namespaces. Policies are compared across every namespace the operator watches. Each policy records the database its connection reached, as reported by the server, in `status.resolved_database_target`, and policies compare those records. Previously only policies sharing a namespace and Secret were compared, so overlapping policies elsewhere could revoke each other's grants on every reconcile. Roles and memberships are server-wide, so policies on different databases of one server are compared too, on the rules about roles, memberships and retirement. **Upgrade note:** such policies now report `ConflictingPolicy` when they can undo each other's work, for example when both manage the same role, one removes members another adds, one grants what the other declares `ensure: absent` on the same database, or an `adopt` or `authoritative` policy can revoke privileges another grants in a schema both name. Policies that only grant to the same role in different schemas do not conflict. If several policies declare one role, keep the full declaration in the policy that creates it and set `external: true` in the others. Apply the updated CRDs: until then the API server prunes the new status field and detection falls back to comparing connections, as before.
- The bundle examples in the bundle composition guide and manifest reference failed composition: a shared `default_owner` made the bindings-only fragment claim schema ownership. The examples now set `owner` explicitly in the owning fragment, the reference explains the rule, and a test composes every bundle in the docs. (#263)
- A policy that declares the executor's membership in a role no longer fails when the same apply creates a schema owned by that role, transfers a schema to it, or sets its default privileges. pgroles now grants a membership that has no existing edge right after creating and altering roles, before schemas, grants and default privileges, whatever the membership's options and whether the plan creates the role or it already exists. PostgreSQL 16+ gives the creating role only `ADMIN` unless its session sets `createrole_self_grant`, so the declared membership used to arrive too late. Option changes and removals keep their place in the plan. **Upgrade note:** Policies that declare the executor's membership in a role they create as `inherit: false`, and set default privileges for that role, now need `inherit: true`: the declared grant now runs first and replaces the inheriting edge `createrole_self_grant` gave the executor. (#268)
- The authority preflight reports schema ownership changes that used to fail partway through an apply. `SchemaOwnerSet` means the executor cannot `SET ROLE` to the schema's new owner at the point where the plan creates or transfers the schema ("must be able to SET ROLE"). `SchemaCurrentOwner` means the executor does not inherit the privileges of the schema's current owner when the plan transfers it ("must be owner of schema"). `CREATE` on the database is not checked. The preflight also reports `DefaultPrivilegeOwner` when a declared `inherit: false` membership replaces the inheriting access that `createrole_self_grant` gave the executor before a default-privilege change for that owner. (#268)
- An executor that created a role in an earlier apply can now create schemas for it once the policy declares its membership. On PostgreSQL 16+, `CREATE ROLE` leaves a non-superuser executor an ADMIN-only edge, and pgroles used to plan the declared membership as an option increase with `SET FALSE`, so `CREATE SCHEMA ... AUTHORIZATION` stayed blocked by `SchemaOwnerSet` on every reconcile. When that edge is the executor's only edge into the role and the declaration differs from it, the membership is now granted as a new one, with PostgreSQL's default SET and without ADMIN, before the statements that use it. (#272)

### For library users

- `pgroles-inspect` is built on sqlx 0.9, so callers that pass a `PgPool` to `inspect()` or the preflight functions must use sqlx 0.9 too. With the `azure` feature it builds its HTTP client with an explicit ring-backed rustls configuration and installs no process-wide crypto provider. (#274)
- `pgroles_inspect::detect_server_endpoint` returns a `ServerEndpoint` with the database, address and port the server reports for the connection. (#263)
- `pgroles_core::manifest::validate_ensure_conflicts` is public, so two policies on one database can be checked against each other with the rules one policy is checked against. (#265)
- `pgroles_core::membership_options::omit_creator_admin_grants` drops the `ADMIN` option from executor membership grants that PostgreSQL 16+ already gave the creator, and `RoleGraph::holds_only_creator_admin` reports whether a member's only edge into a role is that creation edge. (#270, #272)

## [0.15.0] - 2026-10-19

### Highlights

- **Azure Database for PostgreSQL with Microsoft Entra Workload Identity.** The operator and CLI can authenticate to Azure Database for PostgreSQL Flexible Server through AKS Workload Identity. Use `connection.params.auth.type: azure_workload_identity` in a policy, or `--auth azure-workload-identity` on the CLI. The short-lived Entra access token is the password and is renewed before it expires, so no password Secret is needed. See [operator connections](https://thepartly.github.io/pgroles/docs/operator-connections/). (#246)
- **pgroles no longer plans to revoke its own authority.** On PostgreSQL 16+, a non-superuser executor never plans to revoke a membership that gives it `ADMIN` on a role, or to remove `ADMIN` from one. When the executor creates a role, PostgreSQL gives it `ADMIN` through a membership attributed to the bootstrap superuser (`alloydbadmin` on AlloyDB, `azuresu` on Azure). The next reconcile in `adopt` or `authoritative` mode planned to revoke it, and the authority preflight blocked the policy with `UnsatisfiableRevoke`. Those policies now converge, whether the executor's membership is undeclared or declared without `admin`. (#254)

### Upgrade notes

- **Apply the 0.15 CRDs before upgrading the controller.** `PostgresPolicy` adds `azure_workload_identity` to `connection.params.auth.type`. Until the CRDs are updated, the API server rejects policies that use it. Other connection settings are unchanged. See [Upgrading the operator](https://thepartly.github.io/pgroles/docs/operator-upgrades/). (#246)
- **New chart value `operator.podLabels`.** It adds labels to the operator pod, such as `azure.workload.identity/use: "true"` for AKS Workload Identity. Existing values are unchanged. (#246)
- **Blocked executor revokes disappear from plans.** A policy that was blocked on revoking the executor's own `ADMIN` membership plans without that revoke after upgrading. Declarations added as a workaround, such as `{ name: <executor>, admin: true, inherit: true }`, can stay. Declaring the executor with `admin: false` no longer removes its `ADMIN`. (#254)

### Added

- Azure Database for PostgreSQL Flexible Server authentication through Microsoft Entra Workload Identity in the CLI and Kubernetes operator, with short-lived token acquisition and operator pool renewal. (#246)
- AKS Workload Identity Helm settings and documentation for passwordless connections and externally managed Entra roles. (#246)

### Fixed

- On PostgreSQL 16+, a non-superuser executor no longer plans to revoke its own `ADMIN OPTION` memberships, or to remove `ADMIN` from them. That covers the membership `CREATE ROLE` gives the executor and a superuser's `GRANT ... WITH ADMIN OPTION` to it. Executor memberships without `ADMIN`, such as the separate one `createrole_self_grant` adds, are still reconciled as declared. The docs explorer derives the same memberships from its snapshot, so its plans match. (#254)
- On PostgreSQL 16+, the authority preflight and the docs explorer judge a membership removal per grantor. Removing one of a member's grants no longer counts as losing the role's inherited privileges while another grant still supplies them, so a later default-privilege revoke for that role is no longer rejected. (#254)
- `UnsatisfiableMembershipOptions` no longer blames "earlier membership reductions" when the executor never inherited the recorded grantor's privileges, for example when turning `inherit` off on a bootstrap-superuser membership. It now says `GRANTED BY` needs privileges the executor does not inherit. (#254)

### For library users

- `RoleGraph::executor_authority_edges` holds the `(role, member, grantor)` memberships through which the inspecting executor holds `ADMIN`, and `MembershipRow::executor_authority` flags them. `diff()` never removes them or reduces their `ADMIN`. Code that builds a `RoleGraph` with a struct literal needs the new field. (#254)
- `pgroles_inspect::auth` and `pgroles_inspect::azure_auth` are public modules providing token-based authentication; `AccessToken` carries a token and its expiry. (#246)

## [0.14.0] - 2026-10-15

### Highlights

- **Candidate previews predict what apply will do.** A `PostgresPolicyCandidate` is now checked against every guard the operator runs before it applies a plan: executor authority, the adopt-mode schema ownership refusal, and role-drop safety. The checks use the parent policy's settings. A change apply would refuse now shows as `Ready=False` with reason `ExecutionBlocked` before you merge it, and `status.executionPreflight` lists each blocker and the guard that raised it. A candidate that repairs a blocked policy can be previewed while that policy is still blocked. (#248)
- **`pgroles diff` warns about what `apply` would refuse.** `diff` and `apply --dry-run` run the same guards as `apply` and print `Warning: apply would refuse this plan: …`. `--review-out` records the schema ownership check in the review file. Exit codes are unchanged. (#248)
- **Membership options change in place on PostgreSQL 16+.** Changing `inherit` or `admin` on a membership now changes that option alone. pgroles no longer revokes and re-grants the membership, so grants made by other roles, such as a cloud provider's administrator or a migration, stay as they are, and `SET` is left alone. A change the executor is not allowed to make is reported before any SQL runs, together with the fix; usually that is declaring the option as the database already has it. (#249)
- **Blocked auto-apply plans wait instead of churning.** Under `approval: auto`, a plan the executor lacks the authority to apply waits as one `Pending` plan. 0.13 approved it, abandoned it, and opened an identical plan every few seconds. The waiting plan applies once the authority exists, and a reviewer can deny it. (#247)

### Upgrade notes

- **Apply the 0.14 CRDs before upgrading the controller.** The CRDs add status fields only, and chart values are unchanged. If a 0.14 controller runs against 0.13 CRDs, the API server drops the new fields without an error: candidates show no `executionPreflight`, and `pgroles reconcile --wait` waits out its timeout. See [Upgrading the operator](https://thepartly.github.io/pgroles/docs/operator-upgrades/). (#252)
- **Alerts on plan phase.** A blocked auto-apply plan now stays `Pending`. Treat a `Pending` plan on a policy reporting `Ready=False` with reason `ExecutorAuthority` as blocked, not as waiting for a reviewer. Denying the plan cancels it. To stop automatic execution, use `approval: manual` or `suspend`. (#247)
- **Expect new plans for PostgreSQL 16+ memberships.** Where a policy's `inherit` or `admin` differs from the database, the first plan after upgrading uses the new per-grantor SQL. Review it before approving. (#249)
- **Plans left behind by 0.13 are retired.** Once a policy has nothing left to change, 0.14 supersedes any of its plans that are still `Pending` or `Approved`, including ones 0.13 approved and abandoned. Candidates those plans were holding at `AwaitingDecision` move on. (#252)
- **Recorded reviews are format v3.** `pgroles diff --review-out` writes `pgroles.review-artifact.v3`. The explorer still opens v2 files from 0.13. Tools that validate review files against the published JSON Schema need the regenerated schema. (#248)
- **`pgroles reconcile --wait` fails fast.** Against a 0.14 operator it exits with an error naming the policy's `Ready` reason as soon as the requested reconcile has run without succeeding, instead of waiting out its timeout. Against an older operator it behaves as before. (#247)

### Added

- `pgroles diff --allow-schema-owner-transfers` evaluates the plan as `apply --allow-schema-owner-transfers` would. (#248)
- `PostgresPolicy.status.lastAttemptedReconcileAt` records the requested reconcile the operator has run, whatever its outcome. Tooling can wait on it instead of guessing. `status.lastHandledReconcileAt` keeps its meaning: the request reconciled or produced a plan. (#247)

### Fixed

- **A stalled Kubernetes request could hold up reconciliation without logging anything.** Every Kubernetes request a reconcile makes now has to finish, response included, within 30 seconds. A stalled request fails, is logged, and is retried. Watches are unaffected. (#252)
- **Plans nothing pointed at could block candidates indefinitely.** A plan whose retirement failed once, or an `Approved` plan from 0.13, stayed live with no reference to it. Plan retention never removed it, and it held the policy's candidates at `AwaitingDecision` while the policy reported `InSync`. Such plans are now retired, and a failed retirement is retried. (#252)
- **Role-drop safety named the wrong objects for other databases.** It looked up another database's dependencies in the current database's catalog, which could name an unrelated local object. It now reports them by catalog and object id. (#248)
- A candidate whose changes disappear drops its earlier preview result, and lock contention no longer withdraws one. (#248)

### For library users

- `pgroles_inspect::evaluate_execution_guards` runs the apply guards with `ExecutionSettings`; `ExecutionGuardFindings::blockers()` names the guard behind each blocker. (#248)
- `pgroles_core::review_artifact` writes `pgroles.review-artifact.v3` and reads v2 and v3 (`READABLE_REVIEW_ARTIFACT_SCHEMA_VERSIONS`). `PreflightCheck` and `EvidenceCheck` gain `SchemaOwnerTransfer`. `pgroles_core::diff::adopt_schema_owner_transfers` lists the adopt-mode ownership transfers in a plan. (#248)
- `pgroles_core::sql::render` and the other `render*` functions return `Result<_, SqlRenderError>`. Pass changes through `pgroles_inspect::resolve_membership_options` against the target database before rendering, as the CLI and operator do. A PostgreSQL 16+ membership option change from `diff()` cannot render until it is resolved. (#249)

## [0.13.0] - 2026-09-24

### Highlights

- **Recorded reviews.** `pgroles diff --review-out review.pgroles.json` saves the plan to a file: the ordered changes, the SQL preview, findings, executor authority per phase, and what it was computed against (pgroles version, PostgreSQL version, policy digest, and the `--target-label` and `--policy-commit` you pass). Passwords, role settings, and comments are left out, and the SQL preview is omitted when any change carries them. Role and object names, managed scope, and labels stay in, so review the file before sharing it outside the team. The Markdown report and stderr print the file's review fingerprint. (#236, #241)
- **Plan explorer.** The docs site has a browser explorer that validates a policy, analyses it against a snapshot, and opens recorded reviews, without connecting to a database. Nothing leaves the browser. (#236, #241)
- **Docs search.** Full-text search across the docs and the Learn PostgreSQL course. (#238)

### Upgrade notes

- **`diff --format json` now redacts more.** Role comments and `config` values are replaced with `"[REDACTED]"`, as passwords already were. Read them from the manifest, not from `diff` output. `--format sql` is unchanged. (#236)
- **The new `diff` flags need 0.13.0.** `--review-out`, `--target-label`, `--policy-commit`, and `--executor-role` are usage errors on earlier versions, and usage errors exit with code 2 like drift does. Pin the version in CI and treat exit code 2 as drift only when the review file was written, as the [PR-comment recipe](https://thepartly.github.io/pgroles/docs/ci-cd/#diff-as-a-pr-comment) does. (#236, #241)
- **Function and procedure grants are matched by input types.** A policy that names a routine that does not exist, a bare name shared by several overloads, or a signature with argument names spelled differently from the catalog now fails at plan time and lists the signatures to use; the operator reports `InvalidRoutineTarget`. In 0.12 the first two failed during apply, and the third applied and then churned (see Fixed). `pgroles generate` now writes input-type signatures such as `process(integer)`; policies generated by earlier versions keep working. (#239)
- **Rust API.** `pgroles-core` gained a default `passwords` feature; builds with `default-features = false` must enable it to keep the SCRAM and password-resolution APIs. The browser authoring endpoints limit policy YAML to 1 MiB (`ManifestError::YamlTooLarge`); the CLI and operator have no byte limit. `pgroles_cli::ValidatedManifest` is now an alias of `authoring::PreparedPolicy`. (#236, #241)

### Fixed

- **Function grants no longer flip on every apply.** `process(integer)` in a policy and `process(job_id integer)` in the catalog are the same function, but 0.12 treated them as two, planning a grant and a revoke of the same routine. In authoritative and adopt modes the grantee lost `EXECUTE` after every second apply while each apply reported success. Type aliases such as `int2` and `smallint` resolve to one target, and contradictory present and absent rules for the same routine fail before apply. (#239)

### Changed

- `diff` no longer computes password verifiers; every format redacts password values. `sql`, `json`, and `summary` still fail when a declared `password.from_env` variable is unset; `markdown` does not read it. (#241)
- The docs are organised into Docs, Learn PostgreSQL, and Explorer, with the product docs grouped by task. New planning and recorded-review guides replace parts of the CI/CD guide; old anchors keep working. (#237)
- The Learn PostgreSQL course has a row-level security lesson. (#236)

### For library users

- `pgroles_core::authoring` is the parse, expansion, and normalisation step shared by the CLI and the explorer; `validate_policy` and `compile_policy` return structured diagnostics with stable codes and field paths. `diff::plan_changes` is the one planner used by the CLI, operator, and explorer. (#236)
- `pgroles_core::review_artifact` types deserialise and carry a JSON Schema, published at `docs/public/generated/review-artifact.schema.json`. (#241)

### Documentation

- The PR-comment CI recipe pins a version that supports `--review-out`, uploads the report and review file, and is exercised by a documentation test. (#236, #241)
- Course corrections: reset-sensitive steps, membership direction, `ADMIN` self-grant implications, creator-specific default privileges, and multi-database retirement. (#236)
- The `pgroles-policy` skill covers the recorded-review workflow. (#236, #241)

## [0.12.0] - 2026-09-08

### Upgrade notes

- Readiness now waits for all required watches to initialize and clears during relists and shutdown. Individual policy failures remain separate from process readiness; allow time for initial synchronization during rollout.
- Candidate plans now honor `preserve_undeclared_grants` before computing approval effects. Review replanned candidates after upgrading: obsolete revokes disappear, and changed effects use the existing revalidation and approval rules.
- Consecutive grantor revokes share role blocks. SQL hashes and statement counts may change; semantic approval identity does not change merely because SQL formatting changes.
- OTLP exports include per-process instance identity and standard SDK metadata. Review backend resource-label mapping and aggregation across replicas. Existing metric names and millisecond units remain unchanged.

### Added

- OTLP metrics and logs share a configurable resource identity, including a default process instance ID. Standard resource environment variables and an optional Helm Downward API example support deployment attribution. (#224)
- Controller readiness waits for required watch synchronization and clears during relists and shutdown. Watch synchronization, watch events, and controller progress have bounded telemetry labels. (#225)
- Optional policy-state monitoring examples include alert rules, Collector configuration, and operational queries. (#226)

### Fixed

- Candidate plans apply the same undeclared object-grant preservation filter as normal reconciliation before computing review SQL and approval effects. Explicit absence assertions, default privileges, and memberships retain their existing semantics. (#230)
- SQL rendering and execution combine consecutive grantor-specific revocations into shared role blocks, preserving change order and restoring the configured execution role. Full SQL, redacted previews, and CLI/operator execution use the same renderer. (#230)
- Authority preflight recognizes PostgreSQL 16+ `createrole_self_grant=inherit` when a non-superuser creates a default-privilege owner in the same plan. Later default revokes account for planned roles, automatic inherited memberships, and membership removals, additions, and inheritance downgrades.

### Documentation

- Correct PostgreSQL 18 privilege, membership, schema-ownership, and candidate-preview guidance; document executor preflight boundaries and upgrade behavior. (#228, #229, #230)

## [0.11.0] - 2026-09-06

### Upgrade notes

- Upgrade all five CRDs from the matching chart before the controller. Plans now include an optional diagnostic `passwordSourceDigest`; the approval digest remains the execution authority.
- Wildcard revocations retain concrete object/grantor attribution. Review the executor's grantor authority and replacement plans; changed effects require fresh approval. Reconciliation concurrency still defaults to one.
- Policy-level `role_pattern` is now effective in CLI manifests where older versions silently ignored it. In Kubernetes, reapply the field after upgrading CRDs and inspect existing schema patterns: values inserted by the previous CRD still override inheritance. Review generated role names before applying a naming change. See the [operator upgrade guide](https://thepartly.github.io/pgroles/docs/operator-upgrades/).
- Rust callers must supply the new optional policy-level `role_pattern` field and use `Option<String>` for `SchemaBinding.role_pattern`. `None` inherits; `Some(pattern)` is an explicit override, even when it equals the built-in pattern.

### Added

- Policy-wide `role_pattern`, inherited by schema bindings with explicit per-schema overrides. CLI bundles also support `shared.role_pattern` and fragment overrides; candidates preserve the same naming content (#97).

- `pgroles diff --format markdown` renders redacted review tables with source attribution, conservative priorities, and a versioned report fingerprint. Existing JSON formats and drift exit codes are unchanged.

### Documentation

- Clarify that `preserve_undeclared_grants` preserves object grants only; default-privilege revocations and membership reconciliation remain unchanged.
- Generate a complete field reference and downloadable served schema for all five CRDs; require source descriptions and detect reference drift in CI.

### Fixed

- Retry plan-name collisions with computed, decided, or differently scoped plans instead of treating them as a successfully created replacement. Interrupted creates resume only with a matching persisted spec. (#185)

- Identify password-source changes when superseding approval plans. Exercise Secret-first crash recovery in a feature-gated operator E2E, including reapproval, credential reuse, and database authentication.

- Wildcard revocations retain concrete object/grantor attribution, including PUBLIC and mixed-owner scopes. Normalization preserves named-object exceptions; owner privileges remain protected. Revocations may produce more concrete plan entries and require fresh approval when effects differ. (#215)
- Operator onboarding examples now name the target database, and documentation validation checks policy semantics in addition to JSON Schema. The CLI quick start uses additive mode; adoption and upgrade guides explain mode and version transitions.

### Changed

- ACL derivation runs on a single bounded blocking worker per process without copying the raw snapshot. Inspection exposes ACL/grantor cardinality and derivation phases; operator telemetry adds processing duration and runtime scheduling lag. Removed redundant ACL query sorting and an intermediate row-pointer allocation. Reconcile concurrency still defaults to one. (#214)

## [0.10.1] - 2026-09-04

### Fixed

- **Bounded operator reconciliation concurrency.** Each controller now runs one reconcile at a time by default, preventing startup and resync bursts from exhausting operator memory, CPU, or database connection pools. Operators provisioned with more CPU can set `RECONCILE_CONCURRENCY` to process independent databases in parallel; `0` restores the previous unbounded behavior. Invalid values prevent the operator from starting and identify the variable in the error.

## [0.10.0] - 2026-08-27

Everything new since 0.9.0. Highlights: revokes now target each grant's recorded grantor, so delegated grants and foreign-granted memberships finally converge — including for non-superuser executors; `PostgresPolicyCandidate` brings a propose–review–promote workflow for policy changes; memberships in PostgreSQL predefined (`pg_*`) and externally managed roles are declaratively manageable; and brownfield adoption is safer with `preserve_undeclared_grants`, protected owner privileges, and explicit approval for schema ownership transfers.

### Upgrade notes

- **The approval digest encoding is now `pgroles.io/approval-effect/v3`**, binding the target database's identity and default-privilege scopes into every approval. On the first reconcile after upgrading, every open plan is superseded and replaced by an equivalent plan under v3; recorded decisions do not carry over, so open plans need one fresh approval. Nothing executes in the meantime. Deliberately, a `pg_upgrade` (fresh `system_identifier`) or a blue-green cutover also invalidates any approval open across it — re-approve the fresh plan afterwards. (#180)
- **Policy content now has explicit size limits.** Identifiers are capped at 63 characters and 63 bytes (where PostgreSQL silently truncates), and every list and map has a bound — 1024 roles, 4096 grants, 2048 memberships, and so on (full table in the [manifest reference](https://thepartly.github.io/pgroles/docs/manifest-reference/)). A policy exceeding a limit is rejected on its next apply with a field-level error; each limit sits at least 20× above the largest policy known to run in production. (#182, #173)
- **Bundle plan JSON is now `pgroles.bundle_plan.v2`**, and `diff --format json` changes shape the same way: default-privilege changes carry a tagged `scope` (`{"type": "schema", "schema": "app"}` or `{"type": "global"}`) in place of the bare `schema` string. **Migration:** read `scope.schema` where you read `schema`, and handle `scope.type == "global"` entries having no schema at all. The `diff` JSON output remains unversioned — treat its shape as unstable and pin the pgroles version if you parse it.
- **`spec.mode: plan` is renamed to `spec.mode: observe`.** The old value keeps working with identical behaviour through a deprecation window (a `ModeValueDeprecated` condition, an operator-log warning, and the `pgroles.deprecated.mode_plan` metric); a future release removes it. Update manifests at your convenience.
- **`password_valid_until` must be a UTC whole-second timestamp** (`YYYY-MM-DDTHH:MM:SSZ`). An offset or fractional-second timestamp is now a field-level validation error — it never converged before (see Fixed below).
- **Declared memberships in `external: true` roles now take effect.** Previous releases accepted these declarations but did not include them in plans. Review the next plan before applying it; pgroles may now grant the declared memberships. Undeclared memberships remain untouched unless the membership rule sets `exclusive: true`. (#200)
- **Adopt-mode schema ownership transfers require explicit approval.** If an adopt plan would change a schema's owner, pass `--allow-schema-owner-transfers` to `pgroles apply` or set `spec.allow_schema_owner_transfers: true` on an apply-mode `PostgresPolicy`. Without the opt-in, apply stops before making changes and the operator reports `OwnerTransferBlocked`; diff and observe mode still show the proposed transfer. (#201)
- **Database grants now name the connected database explicitly.** `object.name` is required for `type: database`, and inspection rejects a name that differs from `current_database()` instead of planning SQL against an ACL it did not inspect. Operator policies report `InvalidDatabaseTarget` for a mismatch.

### Added

- **Revokes target each grant's recorded grantor, so delegated grants converge.** PostgreSQL's [`REVOKE`](https://www.postgresql.org/docs/current/sql-revoke.html) removes only grants attributed to the revoker (a superuser acts as the object owner, or the bootstrap superuser for role memberships), so a privilege granted onward by a delegate — or a membership edge granted by another admin — survived every plain revoke, superuser executors included, and re-planned forever. Inspection now records the grantor of every ACL entry and membership edge (multiple edges per role/member pair are aggregated for diffing and revoked individually), and rendered revokes act as that grantor: `SET ROLE grantor; REVOKE ...;` for object privileges (restoring the connection's configured execution role afterwards), `REVOKE ... GRANTED BY grantor` for memberships. Delegated grants to `PUBLIC` converge the same way. The plan preflight verifies per grantor that the executor can become it and reports what is missing (`UnsatisfiableRevoke`: `diff` warns, `apply` blocks), checking authority phase by phase against the plan's own membership changes so an executable plan is not falsely rejected. Object-ACL grantor targeting works on every supported version; membership targeting uses the per-edge grantor PostgreSQL 16 records, and older servers keep plain membership revokes. Grantor-less plan digests and JSON output are unchanged. See [limitations](https://thepartly.github.io/pgroles/docs/limitations/#grant-options-and-effective-access).
- **`PostgresPolicyCandidate`: propose, review, and promote policy content without touching the live policy.** A candidate points at an existing `PostgresPolicy` and carries only proposed content; execution settings come from the parent. Candidates are immutable once created — the version reviewed is exactly the version approved; revise by filing a successor with `replaces`. Each open candidate gets its own `PostgresPolicyPlan`, computed with the parent's credentials and locks against post-enforcement state, reviewed and decided like any other plan — and candidate planning never writes: no SQL in any state, no generated-password Secrets. Merging an approved candidate's content makes its reviewed plan the one that executes: the operator adopts the candidate's plan (never minting an approval of its own) and executes only if the recomputed effects still match the approved digest; anything else is reported on the candidate (`PromotedWithoutApproval`, `PromotionDigestMismatch`, `PromotionNotExecuted`) rather than ignored. See the [candidate docs](https://thepartly.github.io/pgroles/docs/operator-candidates/) for the `kubectl` and CI recipes. (#182, #173)
- **`pgroles candidate` covers the review side of the candidate workflow.** `create` files a candidate from an ordinary manifest, validated locally through the same path as `pgroles validate` and created with `generateName` so concurrent proposals never collide; `list`, `status`, and `diff` show every candidate's phase and digest, expand one down to its plan's decision and promotion state, and print the SQL approving it would run. Deciding a plan stays `kubectl`-shaped on purpose: it is a status write gated by admission, so `decidedBy` records an authenticated identity. (#189)
- **Approvals are bound to the database they were reviewed against.** Every plan records the server's physical identity (`pg_control_system().system_identifier`) and a logical fingerprint of the resolved host, port, and database; if either changes between approval and execution, the plan is superseded instead of executed. Set `spec.connection.requirePhysicalIdentity: true` to stop reconciliation entirely (`TargetIdentityBlocked`) when the identifier cannot be read. URL-mode connections bind the endpoint they resolve to, not only the Secret name — editing the URL inside a referenced Secret is no longer invisible to an open approval, while credential rotation still does not invalidate one. (#180, #185)
- **Manage memberships in PostgreSQL predefined roles and `external: true` roles.** Membership rules can grant roles such as `pg_monitor` directly, without adding them to `roles`. By default pgroles manages only the declared members; set `exclusive: true` to revoke other ordinary members as well. PostgreSQL's built-in `pg_*` hierarchy is always preserved. `generate` exports predefined-role memberships, `inspect` reports them, and the preflight checks the executor's `ADMIN OPTION` and the role's availability on the connected PostgreSQL version. (#200)
- **Preserve existing grants while adopting a role.** Set `preserve_undeclared_grants: true` on a role to add its declared privileges without removing other in-scope grants; explicit `ensure: absent` rules still revoke access. Remove the setting once the role's complete access has been captured in policy. (#201)
- **Owner-wide default privileges.** `default_privileges` entries accept `scope: {type: global}` beside the `schema:` shorthand, emitting `ALTER DEFAULT PRIVILEGES FOR ROLE ...` with no `IN SCHEMA` clause — the layer that applies to every schema an owner creates objects in. Inspection reads the global layer for exactly the declared `(owner, object type)` pairs, reporting the *effective* default, and excludes owner self-entries so authoritative mode never revokes an owner's own default. See [default privileges](https://thepartly.github.io/pgroles/docs/default-privileges/).
- **`ensure: absent` and a typed `PUBLIC` grantee.** Grant and default-privilege entries accept `ensure: absent`, which revokes a privilege where it is held, and `role: PUBLIC` addresses the pseudo-role — closing the gap where PostgreSQL's built-in `EXECUTE` for `PUBLIC` on every function could never be taken away declaratively. Inspection reports PUBLIC's *effective* privileges, synthesizing `acldefault(...)` where the ACL is still NULL. PUBLIC is reconciled only where a rule names it, in every mode: unmentioned PUBLIC privileges are never revoked, and deleting a `present` PUBLIC rule does not revoke it — switch the rule to `ensure: absent`. `additive` ignores absence assertions with a warning; profiles reject them by name. See [grants](https://thepartly.github.io/pgroles/docs/grants/).
- **Persistent operator plan warnings.** `PostgresPolicy.status.plan_warnings` records warnings such as an undeclared `default_owner` or a pending adopt-mode schema ownership transfer, so they remain visible after reconciliation logs expire. (#201)
- **Interactive PostgreSQL access guide.** The documentation now includes a browser-based course covering roles, ownership, grants, default privileges, drift, offboarding, and security review, with runnable exercises that need no local PostgreSQL. (#197)

### Changed

- **Plan retention is bounded per phase, so replan churn no longer evicts the record of what ran.** The bounds are `Applied` 25 (never fewer than 30 days' worth, hard ceiling 200, measured by `status.appliedAt`), `Failed` and `Rejected` 10 shared, `Superseded` 3; live phases are never evicted, and `pgroles.io/keep=true` still exempts a plan. Each bound is operator-level configuration (`PLAN_RETENTION_*` environment variables, replacing the unusable `max_plans` parameter); an invalid value refuses operator startup. The same bounds govern terminal-candidate pruning, and `keep` on a candidate or its plan exempts the pair. (#194)
- **Planning every open candidate costs one database inspection instead of one each.** The operator reads the database once over the union of the candidates' scopes and derives each candidate's own scoped inspection in memory — each candidate's wildcard expansion and diagnostics stay entirely its own, `spec.target` overrides still inspect for themselves, and a shared-read failure falls back per candidate so a proposal can never break enforcement. `pgroles.candidate.inspections` and `pgroles.candidate.planning.duration` report the cost. (#191)
- **Open candidates are bounded by a budget and a TTL.** At most 32 open candidates per policy are planned per pass (oldest first, so a CI loop cannot evict proposals under review); the rest report `CandidateBudgetExceeded` until older ones are decided or expire — nothing is deleted. An open candidate nobody decides within 14 days becomes `Superseded=True, reason=Expired`. `pgroles.io/keep=true` exempts a candidate from the TTL but not the budget. (#191)
- **Generated password Secrets are created when the approved plan executes, not when it is proposed**, so a rejected or never-approved plan no longer leaves a credential in the cluster. Deleting a generated Secret still rotates the password on the next apply — with a `GeneratedSecretMissing` warning Event first instead of rotating silently. (#181, #174)
- **`spec.schemas`, `spec.roles`, and `spec.retirements` are now map-lists** (keyed by name), so server-side apply merges entries instead of replacing whole lists, and duplicate keys are rejected at `kubectl apply` time. `memberships`, `grants`, and `default_privileges` stay plain arrays. (#126)

### Fixed

- **The operator no longer re-applies a non-convergent plan several times a second.** A plan whose SQL succeeds without changing inspected state re-applied about once a second under `approval: auto`, because each replan minted a fresh plan and every plan status write woke the controller. The reconciler now detects that identical effects were just applied and still diff, reports `Ready=False` with reason `NonConvergentPlan`, and retries at the policy interval.
- **`password_valid_until` now converges.** Offsets and fractional seconds could never compare equal to the inspected UTC whole-second rendering, and `VALID UNTIL 'infinity'`/`'-infinity'` inspected as an empty string — each re-planned an `ALTER ROLE` on every run. `infinity` now inspects as "no expiration", `-infinity` stays distinguishable so one apply repairs it, and validation accepts exactly the convergent form.
- **Never revoke an object's privileges from its owner.** pgroles previously interpreted PostgreSQL's implicit owner privileges as ordinary grants and could plan revocations against the owner after another ACL was added. Owner access is now protected across every managed object type, including wildcard rules, and generated manifests omit these implicit privileges. (#201)
- The Kyverno plan-decision policy no longer identifies the operator by a hardcoded ServiceAccount name — decision rules exempt callers holding the logical `manage` verb on the parent `PostgresPolicy`, checked with a `SubjectAccessReview`, so one policy covers any operator install and the standing bypass for anyone able to impersonate the hardcoded account is gone. Every newly terminal decision still records the authenticated identity; under `approval: auto`, `decidedBy` names the operator's ServiceAccount. (#187, #179)
- A superseded plan names why it was superseded (effects changed, effects vanished, replaced, or the target moved) instead of always claiming the database changed, and superseding no longer tries to rewrite the decision recorded on the plan — the reviewer's record stays exactly as they left it. (#184, #185)
- Plan lifecycle robustness: a crash between retiring a plan and creating its replacement can no longer leave a policy with nothing actionable; `status.current_plan_ref` is cleared before its plan is retired; a `mode: observe` policy retires its pending plan when drift disappears out of band; and a change set waiting out its failure-retry window reports `PlanFailedRetryBackoff` instead of "awaiting approval". (#185)
- The plan approval documentation describes the mechanism that exists — a status-subresource decision with `decidedBy` — with working `kubectl` commands; `kubectl get pgplan -o wide` shows the digest a decision actually binds; and the operator's RBAC covers the candidate `patch` and `delete` it performs. (#182, #184)

## [0.10.0-alpha.2] - 2026-08-24

This prerelease makes brownfield adoption safer and adds declarative management of memberships in PostgreSQL predefined and externally managed roles.

### Upgrade notes

- **Declared memberships in `external: true` roles now take effect.** Previous releases accepted these declarations but did not include them in plans. Review the next plan before applying it; pgroles may now grant the declared memberships. Undeclared memberships remain untouched unless the membership rule sets `exclusive: true`. (#200)
- **Adopt-mode schema ownership transfers require explicit approval.** If an adopt plan would change a schema's owner, pass `--allow-schema-owner-transfers` to `pgroles apply` or set `spec.allow_schema_owner_transfers: true` on an apply-mode `PostgresPolicy`. Without the opt-in, apply stops before making changes and the operator reports `OwnerTransferBlocked`. Diff and observe mode continue to show the proposed transfer. (#201)

### Added

- **Manage memberships in PostgreSQL predefined roles and `external: true` roles.** Membership rules can grant roles such as `pg_monitor` directly, without adding them to `roles`. By default pgroles manages only the declared members; set `exclusive: true` to revoke other ordinary members as well. PostgreSQL's built-in `pg_*` role hierarchy is always preserved. `generate` now exports predefined-role memberships, `inspect` reports them, and preflight checks that the executor has the required `ADMIN OPTION` and that the role is available on the connected PostgreSQL version. (#200)
- **Preserve existing grants while adopting a role.** Set `preserve_undeclared_grants: true` on a role to add its declared privileges without removing other in-scope grants. Explicit `ensure: absent` rules still revoke access. Remove the setting once the role's complete access has been captured in policy. (#201)
- **Persistent operator plan warnings.** `PostgresPolicy.status.plan_warnings` records warnings such as an undeclared `default_owner` or a pending adopt-mode schema ownership transfer, so they remain visible after reconciliation logs expire. (#201)
- **Interactive PostgreSQL access guide.** The documentation now includes a browser-based course covering roles, ownership, grants, default privileges, drift, offboarding, and security review, with runnable exercises that do not require a local PostgreSQL installation. (#197)

### Fixed

- **Never revoke an object's privileges from its owner.** pgroles previously interpreted PostgreSQL's implicit owner privileges as ordinary grants and could plan revocations against the owner after another ACL was added. Owner access is now protected across tables, views, materialized views, sequences, schemas, routines, types, and databases, including policies that use wildcard rules. Generated manifests also omit these implicit owner privileges. (#201)

## [0.10.0-alpha.1] - 2026-08-21

### Added

- **`PostgresPolicyCandidate`: propose and review policy content without touching the live policy.** A candidate points at an existing `PostgresPolicy` and carries only proposed content — roles, grants, memberships. Everything about execution (interval, mode, approval and, unless `spec.target` overrides it for a preview, the connection) comes from the policy it points at. Once created, a candidate cannot be edited — the API server rejects the write — so the version reviewed is exactly the version approved. To revise a proposal, file a successor:

  ```yaml
  apiVersion: pgroles.io/v1alpha1
  kind: PostgresPolicyCandidate
  metadata:
    generateName: orders-change-
  spec:
    policyRef:
      name: orders
    replaces: orders-change-x7k2p   # marks the earlier draft superseded
    content:
      roles:
        - name: reporting_reader
          login: true
  ```
  (#182, #173)

- **Candidates are planned inside the parent policy's reconcile.** Each open candidate gets its own `PostgresPolicyPlan`, computed with the parent's credentials and locks against post-enforcement database state, and reviewed and decided exactly like any other plan. Candidate planning never writes: no SQL in any state, and no generated-password Secrets. While the parent is failing or has a plan of its own awaiting a decision, candidates wait with `Ready=False, reason=BlockedByActivePolicy`; an active ephemeral grant that touches a candidate's effects sends its plan back for fresh review with `OverlayOverlap`. (#182, #173)

- **Promotion: merging an approved candidate's content makes its reviewed plan the one that executes.** When a policy's content digest matches an approved open candidate, the operator adopts that candidate's plan — it never mints an approval of its own — and executes only if the effects recomputed under the lock still match the digest that was approved. Anything that is not a clean promotion is reported on the candidate rather than ignored: merged without approval (`PromotedWithoutApproval`, the ordinary manual flow takes over), content edited after approval (`PromotionDigestMismatch`, nothing executes and the message says the merged spec is not being enforced), or a parent in `mode: observe` (`PromotionNotExecuted`). The [candidate docs](https://thepartly.github.io/pgroles/docs/operator-candidates/) give the `kubectl` and CI recipes for the whole flow. (#182, #173)

- **`pgroles candidate` covers the review side of the candidate workflow, so proposing and reading a change no longer means hand-rolling jsonpath.** `create` files a candidate from the ordinary manifest your PR promotes — validated locally through the same path as `pgroles validate`, so a proposal the API server would reject on size bounds fails on your machine with the same field-level message, and created with `generateName` so two people filing against one policy never collide. `list` shows every candidate for a policy with its phase, digest, plan and condition reasons; `status` expands one of them down to its plan's decision, who made it, whether it is still current, and what promotion had to say; `diff` prints the SQL approving it would run, reading the gzipped ConfigMap when the plan is too large to inline. Each command fails with a specific reason rather than printing something misreadable — a plan that stores only a truncated preview is an error, not a short diff. Deciding a plan stays `kubectl`-shaped on purpose: it is a status write gated by admission so `decidedBy` records an authenticated identity, and a CLI verb would blur who authenticated it. (#189)

- **Approvals are bound to the database they were reviewed against, not just the Secret that reaches it.** Every plan records the server's physical identity (`pg_control_system().system_identifier`, the storage lineage) and a logical fingerprint of the resolved host, port and database, and both are part of the approval digest. If either changes between approval and execution — or the physical identifier was readable at approval and is not at execution — the plan is superseded instead of executed. Set `spec.connection.requirePhysicalIdentity: true` to stop reconciliation entirely (`TargetIdentityBlocked`) when the identifier cannot be read, e.g. on engines that only speak the PostgreSQL protocol. (#180, #173)

- **Owner-wide default privileges.** `default_privileges` entries accept `scope: {type: global}` beside the existing `schema:` shorthand, emitting `ALTER DEFAULT PRIVILEGES FOR ROLE ...` with no `IN SCHEMA` clause. PostgreSQL keeps default privileges in two layers, and only the global one applies to every schema an owner creates objects in — including schemas no policy manages. Inspection reads the global layer for exactly the `(owner, object type)` pairs a manifest declares, reporting the *effective* default so a database with no explicit `pg_default_acl` row still compares against what PostgreSQL will apply. Owner self-entries are excluded, because every `ALTER DEFAULT PRIVILEGES` materializes the owner's implicit self-grant into the stored row and reporting it would make authoritative mode revoke the owner's own default on the next reconcile. Global changes are counted on their own line in `diff` output, and in a bundle only the document owning the owner role may declare them. See [default privileges](https://thepartly.github.io/pgroles/docs/default-privileges/).

- **`ensure: absent` and a typed `PUBLIC` grantee.** PostgreSQL grants `EXECUTE` on every function to `PUBLIC` without writing an ACL entry, so no combination of positive grants could take it away — a `SECURITY DEFINER` routine stayed callable by every role. Grant entries and default-privilege entries now accept `ensure: absent`, which revokes a privilege where it is held, and `role: PUBLIC` addresses the pseudo-role (rendered unquoted, never as the identifier `"PUBLIC"`). Inspection reports PUBLIC's *effective* privileges, synthesizing `acldefault(...)` where the ACL is still NULL, so a fresh database plans the revoke it needs. Pair an object-level absence rule with a global default-privilege one to cover both today's objects and tomorrow's. **PUBLIC is reconciled only where a rule names it**, in every mode: a PUBLIC privilege no rule mentions is never revoked, and deleting a `present` PUBLIC rule does not revoke it — switch the rule to `ensure: absent`. `additive` ignores absence assertions with a warning, since it never revokes; `adopt` and `authoritative` apply them. A profile is an additive template, so a profile grant or default privilege that sets `ensure: absent` is rejected by name instead of expanding to its opposite. Preflight warns on `diff` and dry runs, and blocks a real apply, when the executor cannot act as a default-privilege owner or cannot revoke on objects it does not own — a PUBLIC revoke without that authority silently changes nothing and would otherwise re-plan forever. See [grants](https://thepartly.github.io/pgroles/docs/grants/) and [default privileges](https://thepartly.github.io/pgroles/docs/default-privileges/).

### Changed

- **Plan retention is bounded per phase, so replan churn no longer evicts the record of what ran.** Terminal plans were trimmed as one pool of 10 by creation time. `Superseded` is generated churn — every replan supersedes its predecessor — so on an active policy it filled the pool and deleted the `Applied` plans, which are the audit record of what actually executed against the database. The least informative state was evicting the most informative one. The bounds are now `Applied` 25 (never fewer than 30 days' worth, hard ceiling 200), `Failed` and `Rejected` 10 shared, `Superseded` 3; `Pending`, `Approved` and `Applying` are live and never evicted. The age floor makes the retained span a stated period rather than a function of how often a policy applies, and the ceiling stops that promise becoming unbounded growth. `pgroles.io/keep=true` still exempts a plan from every bound. Each bound is operator-level configuration — `PLAN_RETENTION_APPLIED`, `PLAN_RETENTION_APPLIED_MIN_AGE`, `PLAN_RETENTION_APPLIED_CEILING`, `PLAN_RETENTION_DECIDED`, `PLAN_RETENTION_SUPERSEDED` on the operator environment, replacing the `max_plans` parameter that nothing could ever set — and an invalid value refuses operator startup with the variable named. Deliberately not a `PostgresPolicy` field: retention caps object growth in the cluster, and the per-object need is what the `keep` label is for. The `Applied` bounds measure — and order — by `status.appliedAt`, not object creation, so a plan that waited on a reviewer is not already outside its floor the moment it executes. They also govern terminal-candidate pruning: deleting a candidate cascades to the plan it owns, so a promoted candidate owning an `Applied` plan is held to the `Applied` bounds instead of the flat terminal-candidate bound, and `pgroles.io/keep=true` on either the candidate or its plan exempts the pair. (#194)

- **Bundle plan JSON is now `pgroles.bundle_plan.v2`.** Default-privilege changes and their ownership keys carry a tagged `scope` (`{"type": "schema", "schema": "app"}` or `{"type": "global"}`) in place of the bare `schema` string, which could not express a global rule. **Migration:** read `scope.schema` where you read `schema`, and handle `scope.type == "global"` entries having no schema at all.

- **`diff --format json` carries the same tagged `scope` on default-privilege changes.** Unlike bundle output it has no `schema_version` field to bump, so nothing announces the change in the payload itself. **Migration:** the same one as above — read `scope.schema` where you read `schema`, and handle `scope.type == "global"` entries having no schema. This output is a bare array of changes and stays unversioned for now, so treat its shape as unstable and pin the pgroles version if you parse it.

- **Database grants now name the connected database explicitly.** `object.name` is required for `type: database`, and inspection rejects a name that differs from `current_database()` instead of planning SQL against an ACL it did not inspect. Operator policies report `InvalidDatabaseTarget` for a mismatch.

- **`spec.mode: plan` is renamed to `spec.mode: observe`, with a deprecation window.** "Plan" now names exactly one thing, the `PostgresPolicyPlan` resource; the `ApprovalIgnored` reason `PlanModeNeverExecutes` is now `ObserveModeNeverExecutes`. The old value keeps working: `mode: plan` stays an accepted schema value with identical behaviour, so a GitOps controller re-applying an existing manifest is unaffected by the upgrade. A policy using it reports a `ModeValueDeprecated` condition, warns in the operator log, and counts toward `pgroles.deprecated.mode_plan`.
  **Upgrade:** change `mode: plan` to `mode: observe` in your manifests at your convenience — a future release removes the `plan` value, and that removal will be the breaking change.

- **BREAKING: policy content now has explicit size limits.** Identifiers (role, schema, owner, member names) are capped at 63 characters *and* 63 bytes — the point past which PostgreSQL silently truncates — and every list and map has a bound: 1024 roles, 4096 grants, 2048 memberships, and so on (full table in the [manifest reference](https://thepartly.github.io/pgroles/docs/manifest-reference/)). The bounds apply to `PostgresPolicy`, to candidates, and to `pgroles validate` alike, and they are what makes candidate immutability enforceable by the API server.
  **Upgrade:** a policy exceeding a limit is rejected on its next apply with a field-level error. Each limit sits at least 20× above the corresponding count in the largest policy known to run in production; previously the same policy would eventually have hit an opaque `etcdserver: request is too large`. (#182, #173)

- **BREAKING: the approval digest encoding is now `pgroles.io/approval-effect/v3`.** v2 binds the target identity above, and v3 additionally carries a default-privilege rule's scope as a tagged `scope` value instead of a bare `schema` string, which could not express an owner-wide rule.
  **Upgrade:** on the first reconcile after upgrading, every open plan is superseded and replaced by an equivalent plan under v3, and recorded decisions do not carry over — open plans need one fresh approval. Nothing executes in the meantime. Deliberately, a `pg_upgrade` (fresh `system_identifier`) or a blue-green cutover also moves the identity and invalidates any approval open across it; re-approve the fresh plan afterwards. (#180)

- **URL-mode connections bind the endpoint they resolve to**, not only the Secret name and key — editing the URL inside a referenced Secret is no longer invisible to an open approval. Credentials stay excluded, so password and token rotation still do not invalidate approvals. (#180, #185)

- **Generated password Secrets are created when the approved plan executes, not when it is proposed.** A plan that is rejected or never approved no longer leaves a credential in the cluster. Existing Secrets are read and reused, and `approval: auto` behaves as before. Deleting a generated Secret still rotates the password on the next apply — the policy now warns first with a `GeneratedSecretMissing` Event instead of rotating silently. (#181, #174)

- **Planning every open candidate now costs one database inspection instead of one each.** Candidate plans are computed inside the parent policy's reconcile, holding the parent's advisory lock, so the cost of reviewing proposals used to be charged to enforcement of the live policy: ten open candidates meant ten full inspections before the policy itself could be reconciled. The operator now computes each candidate's inspection scope from its content, reads the database once over the union of those scopes, and derives each candidate's own scoped inspection from that read in memory. Deriving is not sharing the *policy's* answer — a candidate's scope, wildcard expansion and diagnostics are still entirely its own, and a scope the shared read does not cover is refused rather than answered narrowly. Candidates with a `spec.target` override are a different database and still inspect for themselves, as does every candidate if the shared read fails: a proposal must never break enforcement. `pgroles.candidate.inspections` and `pgroles.candidate.planning.duration` report whether the cost is actually flat in the candidate count. (#191)

- **Open candidates are bounded by a budget and a TTL, not just by retention.** Retention prunes candidates that are already finished; these bound work that has not happened yet, since planning an open candidate happens inside the parent's reconcile while it holds its locks. At most 32 open candidates per policy are planned in one pass — the oldest, so a CI loop filing a candidate per push cannot evict proposals already under review — and the rest report `Ready=False, reason=CandidateBudgetExceeded` until older ones are decided or expire. Nothing is deleted: an over-budget candidate is somebody's proposal, not garbage. Separately, an open candidate nobody decides within 14 days of filing becomes `Superseded=True, reason=Expired`, on the grounds that it is abandoned rather than under review, and retention then prunes it normally. `pgroles.io/keep=true` exempts a candidate from the TTL and from retention pruning, but not from the budget: a kept candidate past the budget reports `CandidateBudgetExceeded` like any other, so the label cannot be used to enlarge the bound. (#191)

- **`spec.schemas`, `spec.roles` and `spec.retirements` are now map-lists** (keyed by `name`, `name` and `role`), so server-side apply merges entries instead of replacing whole lists, and a manifest with duplicate keys is rejected at `kubectl apply` instead of failing later at reconcile time. `memberships`, `grants` and `default_privileges` stay plain arrays: their natural keys are composite or legitimately repeat. (#126)

### Fixed

- The Kyverno plan-decision policy no longer identifies the operator by ServiceAccount name. Both decision rules now exempt callers holding the logical `manage` verb on the parent `PostgresPolicy`, checked with a `SubjectAccessReview` — the same shape the ephemeral-access policy already used for controller-owned writes — and the operator's ClusterRole grants it. The hardcoded `system:serviceaccount:pgroles-system:pgroles-operator` was wrong in both directions and silently so: it stalls plans when it names an account the operator does not run as, and it is a standing bypass of the approve-verb check for anyone able to create or impersonate that account in a cluster that installs the operator elsewhere. One policy now covers any number of operators under any names and namespaces, nothing install-specific is templated into it, and `k8s/security/plan-decision-kyverno.yaml` applies unmodified. The exemption covers the approve check only — every newly terminal decision still records the identity the API server authenticated, controllers included, so under `approval: auto` `decidedBy` now names the operator's ServiceAccount while the condition's `AutoApproved` reason carries the mechanism. Grant `manage` on `postgrespolicies` to controllers only. (#187, #179)
- The plan approval documentation now describes the mechanism that exists — a decision written to the plan's status subresource together with `decidedBy` — with working `kubectl` commands for both approval and rejection. The CLI commands it used to invent are gone; what genuinely remains unbuilt is confined to one callout. (#184, #173)
- A superseded plan names why it was superseded — effects changed, effects vanished, replaced by a newer plan, or the target moved — instead of always claiming the database changed. A moved target reports the specific identity reason. (#184)
- `kubectl get pgplan -o wide` shows the change digest a decision actually binds (`Digest` column), not just the SQL preview hash. (#184)
- Superseding a plan no longer tries to rewrite the decision recorded on it — a write the plan CRD itself rejects, which left decided plans stuck actionable against a real API server. A plan is voided by its phase, with the cause on a `Superseded=True` condition, and the decision record stays exactly as the reviewer left it. (#185, #182)
- The operator's RBAC now covers the candidate `patch` (adoption) and `delete` (retention) it actually performs. (#182)
- A crash between retiring a plan and creating its replacement can no longer leave a policy with nothing actionable: the old plan is retired only after the replacement is visible, on every path. (#185)
- `status.current_plan_ref` is cleared before the plan it points at is retired, so an interrupted reconcile leaves a findable pending plan rather than a dangling reference. (#185)
- A `mode: observe` policy now retires its pending plan when drift disappears out of band, instead of reporting `InSync` while `current_plan_ref` points at a stale plan. (#185)
- A change set waiting out its failure-retry window is reported as `PlanFailedRetryBackoff` instead of "awaiting approval" beside a Failed plan with no decision to make. (#185)

## [0.9.0] - 2026-08-14

### Added

- **Bounded, request-driven PostgreSQL memberships in Kubernetes.** `EphemeralAccessPolicy` defines a requestable bundle; immutable `EphemeralAccessRequest` resources resolve, activate, expire, and revoke one grant without touching the durable `PostgresPolicy`. **`approval.mode: Required` is only a real approval boundary under admission enforcement** — approving and otherwise managing a request are the same write to `ephemeralaccessrequests/status`, so RBAC alone cannot separate them. Deploy the CI-tested Kyverno profile in `k8s/security/`, or front the API with a trusted broker, before relying on it: [securing ephemeral access](https://thepartly.github.io/pgroles/docs/ephemeral-access-security/) sets out the three trust postures. Requires PostgreSQL 16 or later. (#158)
- **A generated [Helm chart reference](charts/pgroles-operator/README.md) documenting every value.** Previously 14 of the 21 chart values were undocumented, including `serviceAccount.annotations` (required for GKE Workload Identity) and the `EPHEMERAL_ACCESS_MAXIMUM_DURATION` / `EPHEMERAL_ACCESS_MAX_PENDING_TTL` ceilings. Generated by helm-docs from `values.yaml`; CI fails if it drifts.
- **Approving a plan that can never execute is now reported.** A policy in `spec.mode: plan` never consults `spec.approval`, so annotating its plan is accepted and then does nothing — indistinguishable from a stalled operator. The policy now reports an `ApprovalIgnored` condition and a warning Event, pointing at `mode: apply` with `approval: manual`, which is the combination that gates an apply.
- **Namespace-scoped operator deployments.** The chart value `operator.watchNamespace` sets `WATCH_NAMESPACE`, which scopes every operator watch and conflict-detection list to one namespace, and switches the chart from `ClusterRole`/`ClusterRoleBinding` to a namespaced `Role`/`RoleBinding`. Unset, the operator remains cluster-scoped as before. (#162)

### Changed

- **Ephemeral-access reconciliation is now proportional to the requests relevant to one policy**, instead of listing and filtering every retained `EphemeralAccessRequest` in the namespace on each pass. The request controller's existing watch feeds a shared index keyed by access-policy name and by resolved access-policy and target-policy UID; effective-graph composition, access-policy triggers, and scoped cleanup read that index and the namespace-wide LIST calls are gone. Indexes and the controller-owned UID labels added alongside them are routing optimizations only — every authorization and ownership decision still verifies the immutable UIDs in `status.resolvedAccess`. New OTLP metrics report cache size, indexed lookup sizes, and ephemeral reconcile duration and concurrency by resource kind. (#162)

### Deprecated

- **Omitting `spec.approval` on a `PostgresPolicy`.** Behaviour is unchanged — the value is still inferred from `spec.mode` (`apply` → `auto`, `plan` → `manual`) — but the inference hides whether a human gates SQL execution behind an unrelated field, and `spec.mode` itself defaults to `apply`. Policies relying on it report an `ApprovalUnset` condition and increment `pgroles.deprecated.approval_unset`. **Migration:** write down the value you already get. A future release will reject the omission. (#73)

### Removed

- **`PostgresPolicy` status fields `planned_sql`, `planned_sql_truncated`, and `last_reconcile_time`.** Superseded by `PostgresPolicyPlan` in 0.5.0, but still written on every reconcile with pending changes. **Migration:** read plan SQL from the plan the policy points at — `kubectl get pgplan $(kubectl get pgr <policy> -o jsonpath='{.status.current_plan_ref.name}') -o jsonpath='{.status.sqlInline}'` — falling back to the gzipped ConfigMap in `status.sqlRef`, or a truncated `status.sqlInline` for plans too large for either. Replace `last_reconcile_time` with `status.last_successful_reconcile_time`. (#73)
- **`OperatorContext::new`**, in the `pgroles-operator` crate. It could not supply the shared request index the reconcilers now read, so a context built through it produced lookups that no watch ever fed. **Migration:** use `OperatorContext::new_with_runtime_config`, passing the `RequestIndex` fed by the request controller's watch and the optional watch namespace. (#162)

### Fixed

- **The operator no longer holds PostgreSQL connections open against every database it manages.** Connection pools are cached for the operator's lifetime and inherited sqlx's 10-minute idle timeout, which never elapsed against the 5-minute default requeue interval — each reconcile re-touched the pool first, and sqlx's FIFO idle queue spread those touches across every pooled connection. A pool that once peaked at N concurrent connections therefore occupied N backends indefinitely, per database, whether or not anything was reconciling. Pools now drain to zero between reconciles.

## [0.8.0] - 2026-08-02

### Fixed

- **Policy names longer than 63 characters no longer break plan creation, plan lookup, and cleanup.** Kubernetes caps label values at 63 bytes but allows resource names up to 253, and the operator conflated the two rules. Three defects followed. A sanitized label value truncated at the cap could land on a separator and be rejected outright, so the plan ConfigMap failed to write and the policy stopped reconciling (thanks @aarons-afk for the report and original fix, #146). `generate_plan_name` cut the policy-name prefix without trimming an exposed `.` or `-`, so the appended `-plan-…` began a new DNS label with a separator and the API server refused the plan. And `is_valid_secret_name` rejected `generatePassword.secretName` values beginning with a digit, which Kubernetes permits. All three rules now come from one module (`k8s_names`) that restates them once, with property tests over a hostile alphabet — including multi-byte UTF-8, which an earlier fix attempt silently truncated mid-character.
- **Plans and plan-SQL ConfigMaps are now matched to their policy by controller-owner UID rather than by a truncated label.** The `pgroles.io/policy` label carries at most 63 bytes of a name that may be 253, so two policies sharing a 63-byte prefix selected each other's plans and SQL ConfigMaps — cross-approving and cross-deleting them — and the plan→policy watch never matched for any longer name, so approvals and status transitions silently stopped waking the reconciler. The label remains as a server-side prefilter; identity is now the UID at every lookup, approval, and cleanup site, including the create-conflict path, which deletes a colliding non-owned ConfigMap instead of adopting it. **Upgrade note:** deleting a policy with `--cascade=orphan` strips the owner references this depends on, so orphaned plans are no longer re-adopted by a recreated policy of the same name and must be deleted by hand. See [limitations](https://thepartly.github.io/pgroles/docs/limitations/).
- **Schema owner transfers no longer strip the incoming owner's privileges when a stale explicit grant exists.** `ALTER SCHEMA ... OWNER TO z` merges z's pre-existing explicit ACL entry into the new owner entry, so a same-plan `REVOKE` against that stale grant removed the *new owner's* USAGE — leaving the owner unable to resolve its own schema until the next reconcile. The diff engine now suppresses schema revokes whose grantee is that schema's incoming owner in the same plan; the state converges in a single pass. Proven by the live property suite, which previously had to exclude this shape. (#140)

### Added

- **Profiles can now declare `config` defaults for the roles they generate, with `{schema}`/`{profile}` placeholder substitution in values.** The same role-level `ALTER ROLE ... SET` config introduced below is now available on `profiles[].config`, so a per-schema `search_path` default (`config: { search_path: "{schema}" }`) can be declared once and expanded across every `schema x profile` binding instead of repeated per generated role. Placeholders substitute only in values — keys stay literal PostgreSQL parameter names, and the `config.role` membership cross-check applies to generated roles the same as hand-written ones. `pgroles generate --suggest-profiles` never clusters a `config`-carrying role into a profile, keeping it flat instead, since collapsing config maps modulo placeholder substitution risks silently changing what gets applied.
- **Roles can now declare configuration parameter defaults via `config`, managed with `ALTER ROLE ... SET`.** Keys are PostgreSQL setting names (including dot-qualified custom settings like `app.tenant`); values are always strings — quote numbers and booleans (`statement_timeout: "30000"`, `jit: "off"`) — and the same rule is enforced by both the CLI parser and the CRD schema, so a manifest means the same thing in both paths. Settings are diffed against the cluster-wide entries in `pg_roles.rolconfig`: authoritative and adopt modes `RESET` settings present on a managed role but absent from the manifest, while additive mode leaves config on pre-existing roles unchanged (config on newly created roles is still applied). Declaring `config: { role: <group> }` on blue/green login roles makes PostgreSQL `SET ROLE` at connect time, so objects created under either credential are owned by the shared group role and survive password rotation; when the target role is declared in the same manifest, pgroles validates that a matching membership is declared too. `pgroles generate` exports existing role config defaults for brownfield adoption. Per-database settings (`ALTER ROLE ... IN DATABASE`) are not managed. See [examples/zero-downtime-password-rotation.yaml](examples/zero-downtime-password-rotation.yaml). (#132)
- **New [executor privileges](https://thepartly.github.io/pgroles/docs/executor-privileges/) and [limitations](https://thepartly.github.io/pgroles/docs/limitations/) docs pages.** The former documents the minimal `CREATEROLE`-based grant set pgroles needs (verified against a live PostgreSQL 16 server), including the greenfield-vs-brownfield `ADMIN OPTION` distinction and a copy-pasteable bootstrap SQL block. The latter is a single-page, matter-of-fact list of what pgroles does not manage — column-level grants, per-database role settings, server configuration, extensions, row-level security, unmodeled grant object types (domains, FDWs, languages, tablespaces, large objects, publications/subscriptions), password drift, and database creation/ownership.
- **`diff` and `apply` now detect and warn about column-level grants in schemas whose privileges pgroles manages.** pgroles has never managed `GRANT SELECT (col) ON table ...` (it only reads `pg_class`-level ACLs, not `pg_attribute.attacl`), so column-level grants were a silent audit hole in authoritative mode — the manifest looked like the whole truth even when it wasn't. Inspection now aggregates column-level ACL entries per `(schema, relation, grantee)`, including grants to `PUBLIC`, and prints a warning listing the affected columns and privileges via `InspectionDiagnostics`. This is detection only: the grants are still not diffed, revoked, or exported by `generate`, and — unlike an `UnsatisfiableWildcardGrant`, which blocks reconciliation because desired state can't be computed — the warning never blocks `diff`/`apply` or operator reconciliation.

### Changed

- **Documented PostgreSQL version support as 16, 17, and 18 — the versions CI actually tests.** PG 14–15 code paths (the legacy `WITH ADMIN OPTION` grant syntax fallback) remain in the codebase but are now described as best-effort and untested rather than "supported," across the installation, quick start, memberships, architecture docs, and `ROADMAP.md`.
- **Documented a transaction-mode pooler caveat for role configuration defaults.** `config` (including `config.role`) is applied by PostgreSQL at connection start, so behind a pooler like PgBouncer it attaches to pooled server connections rather than individual clients; pooler reset queries do not remove it since PostgreSQL reapplies `ALTER ROLE ... SET` config on every (re)connect. See [role configuration defaults](https://thepartly.github.io/pgroles/docs/manifest-reference/#role-configuration-defaults).

## [0.7.8] - 2026-06-04

### Added

- **Externally managed roles can now be marked `external: true`.** External roles may still be referenced in grants, schema ownership, default privileges, and as members of managed roles, but pgroles will not create, alter, drop, password-manage, or manage memberships granted from those roles. This avoids breaking Cloud SQL IAM users and groups whose `LOGIN` attribute and provider memberships are owned outside pgroles. (#123)
- **Operator reconciles can now be requested immediately with `pgroles reconcile` or the `reconcile.pgroles.io/requestedAt` annotation.** The CLI annotates a `PostgresPolicy` and can optionally wait until `status.lastHandledReconcileAt` records that the operator successfully handled the request. The operator also includes the annotation value in its watch predicate, so changing only the request timestamp triggers a reconcile without mutating the policy spec. (#118)
- **`pgroles render-bundle` composes a policy bundle into a single flat manifest.** Validates and composes the bundle (rejecting scope/ownership conflicts up front), then emits the resulting `PolicyManifest` as YAML with a provenance header recording the source bundle basename, the manifest schema version (`pgroles.manifest.v1`), and the fragments it composed. The output round-trips through `pgroles validate -f` / `diff -f` / `apply -f`, so a bundle can be composed in CI and the rendered manifest wrapped into a `PostgresPolicy` resource in a GitOps repo. Pre-rendering keeps cross-team and cross-environment fragment composition available to operator users without adding operator-side CRDs. The renderer is byte-deterministic across machines: the header records only the bundle file's basename (never an absolute or `pwd`-relative path), and the YAML body is post-processed to strip serde-emitted optional defaults (empty optional sequences, `null` scalars, and the default `role_pattern`) so the file doesn't churn under unrelated upgrades. Required fields like `Membership.members`, `Grant.privileges`, and `DefaultPrivilege.grant`, plus named empty profiles, are preserved even when empty so the rendered manifest always re-parses. `--check <path>` compares against an existing rendered file and exits with code 2 on drift, suitable as a CI gate that catches stale checked-in renders. The new [bundle composition guide](https://thepartly.github.io/pgroles/docs/bundle-composition/) documents when to use each of the three workflows (single manifest, CLI bundle for direct apply, rendered bundle for the operator). Use `--no-header` to omit the header and `--output <path>` to write to a file. (#92)

## [0.7.7] - 2026-05-18

### Added

- **The operator can now `SET ROLE` to a privileged parent role on every pooled connection.** Set `connection.params.setRole: <role>` on a `PostgresPolicy` and the operator's sqlx pool runs `SET ROLE "<role>"` once via `after_connect`, so the session's `current_user` becomes that role and its attributes (`CREATEROLE`, `CREATEDB`, …) apply to every subsequent statement. This unblocks the "operator authenticates as a low-privilege identity (e.g. Cloud SQL IAM user via Workload Identity) that has been granted membership in `cloudsqlsuperuser`" pattern, where PostgreSQL's role membership semantics otherwise refuse role-attribute inheritance. The role identifier is validated at admission time against `^[A-Za-z_][A-Za-z0-9_$-]*$` via the CRD's OpenAPI `pattern`, and `SET ROLE` failures surface as a distinct `SetRoleFailed` status reason instead of being conflated with database connection failures. (#119, #120)

## [0.7.6] - 2026-05-14

### Fixed

- **Wildcard `GRANT EXECUTE` no longer flaps on schemas that contain procedures.** PostgreSQL's `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ...` does not cover procedures, but the inspector includes procedures in routine inventory. Function wildcard grants now render as `ALL ROUTINES`, and specific function/procedure grant and revoke targets render as `ROUTINE`, so manifests using `object.type: function` remain backward-compatible while converging on schemas with extension-installed procedures. (#113, #114)

## [0.7.5] - 2026-05-14

### Added

- **The operator can now authenticate to Cloud SQL with native GKE Workload Identity.** Structured connection params accept `auth.type: gcp_workload_identity`, fetch short-lived Cloud SQL IAM login tokens from the GKE metadata server, optionally impersonate a target Google service account through IAMCredentials, and refresh cached pools before token expiry. Static `password` / `passwordSecret` fields are mutually exclusive with provider-backed auth, and `sslMode` defaults to `require` for this mode. (#114, #115)

### Changed

- **Operator and manifest documentation are easier to validate and navigate.** The docs now include a dedicated manifest reference, a tooling guide with schema-validation examples, and Cloud SQL examples that cover native Workload Identity auth as well as proxy-based connectivity. (#111, #115)

## [0.7.4] - 2026-05-12

### Fixed

- **Wildcard `GRANT EXECUTE` on schemas with long function signatures no longer flaps.** The inventory queries (`fetch_object_inventory` and `fetch_object_inventory_for_wildcards`) `UNION ALL` their per-type rows. All branches except the function one project `object_name` as a PostgreSQL `name`-typed column (`c.relname`, `t.typname`, `n.nspname`, `db.datname`, 63-byte cap), while the function branch projects the text-typed `proname || '(' || identity_args || ')'`. PostgreSQL resolves the UNION result column to the common type — `name` — and silently truncates the text function signatures to 63 bytes. The wildcard satisfaction check in `normalize_wildcard_grants` then iterates the truncated inventory keys against the full-signature grant keys, treats every wildcard on a schema containing a long-signatured function as unsatisfied, and re-emits `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA … TO …` on every reconcile. Cast each `name`-typed `object_name` column to `text` so the UNION result is uniformly text. This closes the residual flap referenced in #105 for non-trivial function inventories (overloaded helpers, custom-typed arguments, extension defaults). (#109)

## [0.7.3] - 2026-05-12

### Fixed

- **Privilege inspection no longer returns PUBLIC / NULL grantee ACL entries.** Extension-installed functions (e.g. `partman`, `pg_stat_statements`) typically carry a `GRANT EXECUTE … TO PUBLIC` entry; previous inspection runs surfaced those PUBLIC rows alongside managed grantees, causing wildcard `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA … TO {role}` to be re-emitted every reconcile because the inspector couldn't reconcile a PUBLIC row against the managed grantee set. Privilege queries now restrict results to the managed-grantee set in SQL, so the wildcard converges. (#108)

### Changed

- **Inspection catalog queries are constrained to the wildcard scope.** `n.nspname = ANY(...)` predicates are added to each leg of inventory and grantability catalog queries so PostgreSQL can apply namespace filtering before joining the unnest scope rows. ACL filtering moves from Rust to SQL via `unnest(aclexplode(...))` with a managed-grantee predicate, reducing inspector wall time on large databases without changing observable behaviour. (#108)

## [0.7.2] - 2026-05-08

### Added

- **Operator OTLP metrics now expose database inspection cost.** The operator records inspection phase durations, inspected object counts, wildcard inventory size, unsatisfied wildcard scope counts, and grantability query/object counts so large-schema deployments can spot catalog-query regressions.

### Changed

- Wildcard diagnostics now avoid grantability catalog scans when current ACLs already satisfy the wildcard, and scope grantability checks to the unsatisfied wildcard schema/object-type pairs.

### Fixed

- **Unsatisfiable wildcard grants now fail with a clear diagnostic instead of re-planning forever.** A wildcard such as `function name: "*"` remains strict desired state: every matching object must either already have the requested privilege or be grantable by the executor. When a matching object is missing the privilege and the executor lacks the corresponding `WITH GRANT OPTION`, CLI `diff`/`plan`/`apply` now stop with `UnsatisfiableWildcardGrant` instead of printing or applying repeated wildcard SQL. The operator reports `Ready=False` and `Degraded=True` with the same reason, leaves no new `PostgresPolicyPlan` or SQL ConfigMap for that reconcile, and retries at the normal policy interval. (#105, #106)

## [0.7.1] - 2026-05-08

### Fixed

- **Wildcard grants no longer flap when an inventory object loses its ACL between reconciles.** When a desired manifest had a wildcard grant (e.g. `function name: "*"`) and an object in scope was `DROP`ped+`CREATE`d externally — for example by a service running its own migrations — the inspector's wildcard-collapse failed and `diff` emitted both a wildcard `GRANT ... ON ALL ... IN SCHEMA` and a per-name `REVOKE` for every previously-granted object. Apply order re-granted everywhere then stripped the previously-known set, the next reconcile observed the inversion, and the controller flapped indefinitely. `diff` now treats a desired wildcard as shadowing per-name revocations of the same privileges within the same `(role, schema, type)` scope; covers both wildcard-only and wildcard-plus-specific-extras manifest shapes. (#104)
- **Status starvation removed for cache-invalidating connection failures.** `reconcile_apply` previously held the in-process per-database lock across the connection probe, so `PostgresPolicy` resources sharing one credentials Secret could serialize on the lock during a Secret rotation to a bad URL — each lock-holder paying the full `POOL_ACQUIRE_TIMEOUT_SECS`. Lock contention requeues silently without updating the policy status, so an unlucky sibling could spend tens of seconds bouncing on the lock before publishing its `Ready=False/DatabaseConnectionFailed` condition. The connection probe now runs *before* lock acquisition, so failures surfaced at pool creation time (first reconcile, or after a Secret-resourceVersion / params-fingerprint cache invalidation) update status independently of concurrent reconciles for the same database target. Connection failures encountered inside the locked DDL phase against an already-cached pool are unaffected. (#104)
- **TLA+ model for wildcard-grant convergence** (`correctness/races/Convergence.tla`). Verifies eventually-permanent convergence under fairness and a finite number of external `DROP+CREATE`s, and produces a recurring-drift counterexample under v0.7.0 semantics. (#104)

## [0.7.0] - 2026-05-06

### Added

- **`pgroles generate --suggest-profiles`** — deterministically refactor flat brownfield manifests into reusable profiles, with live database inventory checks before wildcard collapse so generated profiles do not broaden privileges. (#96)
- **`pgroles_core::suggest` public API** and `pgroles_inspect::fetch_object_inventory` for callers building their own brownfield profile-suggestion pipelines. (#96)

### Fixed

- **Large operator plan SQL previews no longer exceed Kubernetes ConfigMap limits.** Small redacted SQL previews remain inline, large previews are stored as gzip-compressed ConfigMap `binaryData`, and exceptionally large incompressible previews fall back to a truncated inline preview while apply continues to render executable SQL from the in-memory change set. (#98)
- **Status-less `PostgresPolicyPlan` resources and orphaned plan SQL ConfigMaps are cleaned up defensively.** The operator persists SQL artifacts before making plans visible, cleans stale status-less plans and orphaned SQL ConfigMaps before and after reconcile, and also collects stale policy-labeled SQL ConfigMaps left behind by older versions. (#99)
- **Plan storage correctness is modeled in TLA+.** The model covers persistence failure, the invariant that plans are not visible before their SQL artifact is ready, at-most-one actionable plan safety, and eventual cleanup of stale status-less plans and orphan SQL artifacts. (#98, #99)

### Changed

- **BREAKING: `PolicyManifest.profiles` is now `BTreeMap<String, Profile>`** (was `HashMap<String, Profile>`). YAML serialization is now deterministic — two `pgroles generate` runs against the same database produce byte-identical output. Library consumers that construct `PolicyManifest` directly will need to update their map type. The CLI and operator are unaffected. (#96)

## [0.7.0-beta.2] - 2026-05-06

### Fixed

- **Large operator plan SQL previews no longer exceed Kubernetes ConfigMap limits.** Small redacted SQL previews remain inline, large previews are stored as gzip-compressed ConfigMap `binaryData`, and exceptionally large incompressible previews fall back to a truncated inline preview while apply continues to render executable SQL from the in-memory change set. (#98)
- **Status-less `PostgresPolicyPlan` resources and orphaned plan SQL ConfigMaps are cleaned up defensively.** The operator persists SQL artifacts before making plans visible, cleans stale status-less plans and orphaned SQL ConfigMaps before and after reconcile, and also collects stale policy-labeled SQL ConfigMaps left behind by older versions. (#99)
- **Plan storage correctness is modeled in TLA+.** The new model covers persistence failure, the invariant that plans are not visible before their SQL artifact is ready, at-most-one actionable plan safety, and eventual cleanup of stale status-less plans and orphan SQL artifacts. (#98, #99)

## [0.7.0-beta.1] - 2026-05-05

### Added

- **`pgroles generate --suggest-profiles`** — deterministically refactor a flat brownfield manifest into reusable profiles. The suggester clusters roles whose grants share an identical *schema-relative signature* across multiple schemas, picks a uniform role-name pattern (`{schema}-{profile}` / `{schema}_{profile}` / `{profile}-{schema}` / `{profile}_{schema}`) so role names are preserved verbatim, and verifies round-trip equivalence against the flat manifest before committing. Re-runs on databases where a suggested manifest has already been applied are idempotent (auto-generated profile-role comments are recognised and ignored). (#96)
- **Live-DB inventory required for safe wildcard collapse** — the suggester only collapses per-name grants into wildcards (`name: "*"`) when given a complete object inventory from `pgroles_inspect::fetch_object_inventory`. The CLI fetches this automatically. A grant-only view would treat ungranted objects as nonexistent and could broaden privileges; the suggester now refuses to collapse if the provided inventory is missing any object that already appears in input grants. (#96)
- **`pgroles_core::suggest` module** — new public API: `suggest_profiles`, `SuggestOptions`, `SuggestReport`, `SuggestedProfile`, `SkipReason` (with variants `MultiSchema`, `SchemaNotDeclared`, `OwnerMismatch`, `UniqueAttributes`, `UnrepresentableGrant`, `SoleSchema`, `NoUniformPattern`, `SchemaPatternConflict`, `RoundTripFailure`, `IncompleteFullInventory`), `Inventory`, `inventory_from_manifest_grants`, `expand_wildcard_grants`. (#96)
- **`pgroles_inspect::fetch_object_inventory`** re-exported at the crate root for callers building their own suggester pipelines. (#96)

### Changed

- **BREAKING: `PolicyManifest.profiles` is now `BTreeMap<String, Profile>`** (was `HashMap<String, Profile>`). YAML serialization is now deterministic — two `pgroles generate` runs against the same database produce byte-identical output. Library consumers that construct `PolicyManifest` directly will need to update their map type. The CLI and operator are unaffected. (#96)

## [0.6.0] - 2026-04-30

### Added

- **Schema management** — declared schemas (`schemas[].owner`) are now first-class state. pgroles creates missing schemas, converges `OWNER TO`, and filters implicit owner ACLs from inspection/export so plan and apply round-trip cleanly. Plan/apply summaries report schema creations and owner alterations. Generated SQL includes `CREATE SCHEMA` and `ALTER SCHEMA … OWNER TO`. (#90)
- **Profile-level `inherit`** — profiles can set `inherit` on generated roles (already existed for `login`); threaded through to the operator CRD as well. (#95)

### Fixed

- **Additive mode no longer rewrites brownfield role attributes or comments.** Previously a pre-existing role like `accounts_editor LOGIN NOINHERIT` could trigger `ALTER ROLE … NOLOGIN INHERIT` under additive mode, which contradicts incremental adoption semantics. Additive mode now leaves attributes and comments unchanged on pre-existing roles. (#95)
- **CLI execution sticks to a single backend.** When a hostname resolves to multiple PostgreSQL servers, one-shot commands could inspect one backend and execute mutations against another. Connection identity is now pinned for the lifetime of a CLI invocation, and SQL execution failures include the backend identity. (#95)

### Changed

- **Documentation** — README and docs updated with schema-management semantics, examples, operator guidance, additive-brownfield behavior, and generated-role attributes. (#90, #95)
- **Dependency bumps** — `next` 16.2.0 → 16.2.3 in `/docs` (#75); `rand` 0.9.2 → 0.9.3 (#82).

## [0.5.0] - 2026-04-15

### Added

- **PostgresPolicyPlan CRD** — reconciliation plans are now separate Kubernetes resources with their own lifecycle. Plans can be reviewed, approved, rejected, or auto-approved before execution. Includes manual approval via annotations, plan superseding on policy changes, and operator-restart safety. (#74)
- **Operator password management** — the operator can generate random passwords and store them in Kubernetes Secrets with ownerReferences, or sync passwords from existing Secrets. Passwords are sent to PostgreSQL as SCRAM-SHA-256 verifiers (cleartext never crosses the wire). Includes secret rotation detection via resourceVersion tracking. (#65)
- **Structured connection parameters** — `connection.params` supports individual fields for host, port, dbname, username, password, and sslMode. Each field accepts a literal value or a `*Secret` SecretKeySelector reference. Integrates natively with Zalando postgres-operator, CloudNativePG, and CrunchyData PGO without requiring an ExternalSecret intermediary. (#87)
- **Pre-flight schema validation** — the operator validates that every schema referenced by the policy exists in the target database before issuing DDL, surfacing a clear `MissingDatabaseObject` status condition instead of failing mid-transaction. (#80)
- **Plan visibility improvements** — plans include SQL preview annotations, change summary annotations, SQL statement count (post-wildcard expansion), and printer columns for the SQL ConfigMap name and hash (`kubectl get pgplan -o wide`).
- **Printer columns for PostgresPolicy** — `kubectl get pgr` now shows Ready, Mode, Drift, Changes, and Last Reconcile columns.
- **CLI accepts Kubernetes CR manifests** — `pgroles diff/apply/validate` can read `PostgresPolicy` YAML directly (extracts the `spec` from the CR wrapper). (#71)
- **Manifest optional for inspect** — `pgroles inspect` can connect to a database without a manifest file to show the current role state. (#69)
- **Staged adoption guide** — new documentation page covering brownfield adoption patterns and PUBLIC privilege caveats. (#70)

### Fixed

- **Wildcard grant convergence on empty schemas** — wildcard grants on sequences, functions, and other types now converge correctly when no objects of that type exist. Previously re-issued on every reconcile, causing unbounded plan creation. (#84)
- **Missing-object SQL errors classified as non-transient** — SQLSTATE codes 3F000, 42P01, 42883, 42704 are now classified as `Slow` retry with `MissingDatabaseObject` reason instead of exponential transient backoff. (#79)
- **Plan resource deduplication** — recently-failed plans with the same SQL hash are deduplicated within a 120-second window, preventing accumulation during fast retries. (#81)
- **MemberSpec defaults removed from CRD** — `inherit` and `admin` fields are now `Option<bool>` with defaults applied at resolution time, avoiding perpetual ArgoCD diffs when using ServerSideApply. (#83)
- **TLS support for PostgreSQL connections** — the operator and CLI now support TLS connections to PostgreSQL, required for Cloud SQL and other managed services. (#67)

### Changed

- **E2E tests split into 3 parallel suites** — operator scenarios, load tests, and plan lifecycle run concurrently in separate kind clusters, reducing CI wall clock from ~20 min to ~10 min. Shared setup extracted into a composite action. (#85)
- **SCRAM-SHA-256 verifiers** — passwords are always hashed client-side before being sent to PostgreSQL. The verifier is stored alongside the cleartext in generated Secrets. Verified against RFC 7677 known vectors.
- **GitHub Actions updated to Node 24 runtimes.** (#66)

## [0.4.1] - 2026-04-08

### Fixed

- Enable TLS for PostgreSQL connections. (#67)

## [0.4.0] - 2026-04-08

### Added

- Printer columns for `PostgresPolicy` CRD (Ready, Mode, Drift, Changes, Last Reconcile, Age). (#68)

## [0.3.0] - 2026-03-26

### Added

- `pgroles graph` command for role visualization in tree, JSON, dot, and mermaid formats. (#60)

## [0.2.0] - 2026-03-12

### Added

- **Reconciliation modes** (`--mode` flag for CLI, `reconciliation_mode` field for Kubernetes operator):
  - `authoritative` (default): full convergence — anything not in the manifest is revoked or dropped. This is the existing behavior, now explicitly named.
  - `additive`: only grant, never revoke — safe for incremental adoption on existing databases.
  - `adopt`: manage declared roles fully (including revoking excess grants), but never drop undeclared roles.
- `ReconciliationMode` enum and `filter_changes()` post-filter in `pgroles-core` for library consumers.
- **Operator plan mode** via `spec.mode: plan`, including planned SQL in status without mutating PostgreSQL.
- **Password-backed roles** with `password` sources and optional `password_valid_until` support for CLI and operator workflows.
- `pgroles generate --output` for direct brownfield manifest export to a file.
- Live-database integration tests covering all three reconciliation modes.
- Documentation for reconciliation modes in CLI reference, operator guide, and CI/CD guide.

### Changed

- Wildcard relation grants and revokes are now scoped by object subtype, so table wildcards do not accidentally touch views or materialized views.
- The docs site, README, and operator guidance now reflect the current production-focused controller model more accurately.

## [0.1.5] - 2026-03-06

Initial public release.
