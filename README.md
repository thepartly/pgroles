<p align="center">
  <img alt="pgroles logo" src="https://raw.githubusercontent.com/thepartly/pgroles/main/docs/public/logo.svg" width="140" />
</p>

# pgroles

<div align="center">

[![CI](https://github.com/thepartly/pgroles/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/thepartly/pgroles/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/thepartly/pgroles?sort=semver)](https://github.com/thepartly/pgroles/releases)
[![Docs](https://img.shields.io/badge/docs-github_pages-blue)](https://thepartly.github.io/pgroles/)
[![Helm Chart OCI](https://img.shields.io/badge/helm-ghcr.io%2Fthepartly%2Fcharts-informational)](https://github.com/thepartly/pgroles/pkgs/container/charts%2Fpgroles-operator)

</div>

**Terraform-style roles and grants for PostgreSQL.** Declare who can access what in YAML, review the exact SQL, then apply it. When someone grants access by hand, the next diff shows it and how to undo it.

![pgroles reports that the database matches its manifest. Someone then grants an intern access to the customers table by hand. The next diff shows the REVOKE that undoes it, and apply runs it.](docs/demo/demo.gif)

<sub>A real run against PostgreSQL 16. [Record it yourself](docs/demo/record.sh).</sub>

```bash
cargo install pgroles-cli

# Write a manifest from the roles your database already has
pgroles generate --database-url postgres://... > pgroles.yaml

# See what has drifted from it, as SQL
pgroles diff --database-url postgres://...

# Run that SQL
pgroles apply --database-url postgres://...
```

Set `DATABASE_URL` to leave out `--database-url`.

Run it from your terminal or CI, or let the [Kubernetes operator](https://thepartly.github.io/pgroles/docs/operator/) keep databases in line continuously. There are also [pre-built binaries and a Docker image](#install).

## What it changes, and what it leaves alone

By default, pgroles revokes access that declared roles hold beyond the manifest, and drops the roles listed under `retirements`. It never revokes grants from roles the manifest does not declare; it reports the ones that hold access in the schemas it manages. `PUBLIC` privileges require explicit rules.

To adopt it gradually on an existing database, start with `--mode additive`. It preserves undeclared access, enforces only explicit `ensure: absent` grants and default privileges, and leaves attributes, comments, and config defaults unchanged on pre-existing roles. `--mode adopt` manages declared roles fully without dropping any.

## How it works

Define a policy. Profiles are reusable privilege templates that expand across schemas:

```yaml
profiles:
  editor:
    grants:
      - privileges: [USAGE]
        object: { type: schema }
      - privileges: [SELECT, INSERT, UPDATE, DELETE, REFERENCES, TRIGGER]
        object: { type: table, name: "*" }
      - privileges: [USAGE, SELECT, UPDATE]
        object: { type: sequence, name: "*" }
      - privileges: [EXECUTE]
        object: { type: function, name: "*" }
    default_privileges:
      - privileges: [SELECT, INSERT, UPDATE, DELETE, REFERENCES, TRIGGER]
        on_type: table
      - privileges: [USAGE, SELECT, UPDATE]
        on_type: sequence
      - privileges: [EXECUTE]
        on_type: function

  viewer:
    grants:
      - privileges: [USAGE]
        object: { type: schema }
      - privileges: [SELECT]
        object: { type: table, name: "*" }

schemas:
  - name: inventory
    owner: app_owner
    profiles: [editor, viewer]
  - name: catalog
    profiles: [viewer]

roles:
  - name: app-service
    login: true

memberships:
  - role: inventory-editor
    members:
      - name: app-service
```

This generates roles `inventory-editor`, `inventory-viewer`, and `catalog-viewer`, each scoped to their schema. pgroles will create `inventory` if it is missing and keep it owned by `app_owner`. `app-service` gets `inventory-editor` membership.

Run `pgroles diff` to see exactly what SQL will be executed:

```sql
CREATE ROLE "inventory-editor"
  NOLOGIN NOSUPERUSER INHERIT;

GRANT USAGE ON SCHEMA "inventory"
  TO "inventory-editor";
GRANT SELECT, INSERT, UPDATE, DELETE, REFERENCES, TRIGGER
  ON TABLE "inventory"."orders"
  TO "inventory-editor";
GRANT SELECT, INSERT, UPDATE, DELETE, REFERENCES, TRIGGER
  ON TABLE "inventory"."customers"
  TO "inventory-editor";
GRANT USAGE, SELECT, UPDATE
  ON SEQUENCE "inventory"."orders_id_seq"
  TO "inventory-editor";
GRANT EXECUTE
  ON FUNCTION "inventory"."refresh_inventory_cache"()
  TO "inventory-editor";

-- Roles listed under `retirements` get cleaned up:
DROP OWNED BY "old-reader";
DROP ROLE "old-reader";
```

Deleting a role from the manifest does not drop it, because pgroles cannot tell
a removed role from one another system manages. List it under `retirements` to
drop it. Until then, `diff` and `apply` warn about every role the manifest does
not declare that holds direct access in the schemas it manages.

For wildcard relation grants, pgroles expands the current objects of the requested
type safely, so table grants do not accidentally touch views or materialized
views. A wildcard grant remains a strict desired-state declaration: every
matching current object must either already have the requested privilege or be
grantable by the database user running pgroles. If some matching objects are
owned by another role and are missing the required grant option, `diff`, `plan`,
and `apply` fail with an `UnsatisfiableWildcardGrant` diagnostic instead of
printing or applying repeated wildcard SQL.

Then `pgroles apply` to execute it.

## How it compares

| | pgroles | [pgschema](https://www.pgschema.com/) 3.0 | [Terraform PostgreSQL provider](https://github.com/cyrilgdn/terraform-provider-postgresql) |
|---|---|---|---|
| Manages | Access: roles, memberships, grants, default privileges, schema owners | The whole schema, including tables, functions, and row-level security, plus roles and grants | Roles, grants, and default privileges, beside the rest of your infrastructure |
| You write | YAML, with profiles reused across schemas | SQL files, plus TOML for roles | HCL |
| Manual table grant to a declared role | Plans a revoke | Plans a revoke | Seen only if a `postgresql_grant` covers that role, schema, and object type |
| Manual table grant to an undeclared role | Warns, never revokes | Plans a revoke | Not seen |
| Grants on schemas and databases | Yes | No | Yes |
| Column grants | Reported, not managed | Yes | Yes |
| Row-level security policies | No | Yes | No |
| Role passwords | Yes | No | Yes |
| Runs as | CLI or Kubernetes operator | CLI | Terraform |

**Choose pgschema** if you want tables and access in one tool, or need column grants or row-level security. **Choose Terraform** if you have a few roles with simple grants and already run it. **Choose pgroles** if access is its own concern: many schemas with repeating patterns, an existing database to adopt step by step, or temporary access that someone approves. It works beside whichever tool manages your tables; with pgschema, [ignore the roles pgroles manages](https://www.pgschema.com/cli/ignore#privileges) so the two do not undo each other.

pgschema 3.0.1 was tested on the manual grants above; the rest comes from each project's documentation and source, checked in January 2027. [Related tools](https://thepartly.github.io/pgroles/docs/alternatives/) covers these in more depth, along with Atlas, ldap2pg, and CloudNativePG.

## Install

**Pre-built binaries** from [GitHub Releases](https://github.com/thepartly/pgroles/releases) (Linux x86_64/aarch64, macOS x86_64/aarch64).

**Cargo CLI:**
```bash
cargo install pgroles-cli
```

**Rust crates:**
- [`pgroles-cli`](https://crates.io/crates/pgroles-cli) — end-user CLI
- [`pgroles-core`](https://crates.io/crates/pgroles-core) — manifest model, diff engine, SQL rendering
- [`pgroles-inspect`](https://crates.io/crates/pgroles-inspect) — database inspection and managed-provider detection
- [`pgroles-operator`](https://crates.io/crates/pgroles-operator) — Kubernetes operator crate, controller runtime, and CRD types

**Docker:**
```bash
docker run --rm ghcr.io/thepartly/pgroles --help
```

## Features

- **Convergent** — the manifest is the desired state. Missing roles get created, retired roles get dropped, drifted grants get fixed.
- **Reconciliation modes** — `--mode authoritative` (default) for full convergence of declared roles, `--mode additive` to preserve undeclared access and enforce only explicit absences, `--mode adopt` to revoke excess grants without dropping roles. Additive mode is the safest way to start using pgroles on an existing database; review any `ensure: absent` rules first.
- **Profiles** — define privilege templates once, apply them across schemas. Each `schema x profile` pair becomes a role, and profiles can set generated-role `login` and `inherit` attributes.
- **Bundle composition** — compose shared profiles plus multiple scoped policy fragments in the CLI, with duplicate/conflict detection and managed-scope enforcement before diff or apply. Use `pgroles render-bundle --bundle bundle.yaml --output pgroles.yaml` to compose a bundle into a single flat manifest suitable for committing as a `PostgresPolicy` source in GitOps.
- **Schema management** — declared schemas can be created and have ownership converged, while undeclared referenced schemas must already exist.
- **Safer privilege bundles** — common application profiles can pair table, sequence, and function privileges so identity columns and trigger-driven routines are covered together.
- **Brownfield adoption** — `pgroles generate` introspects an existing database and produces a manifest you can refine. Add `--suggest-profiles` to deterministically refactor roles that share a privilege shape across schemas into reusable profiles, with a built-in round-trip check that guarantees the suggested manifest doesn't widen privileges.
- **Reproducible export** — `pgroles generate --output` writes the current database state directly to a manifest file.
- **Drift detection** — `pgroles diff --exit-code` returns exit code 2 on drift, designed for CI gates. Add `--fail-on-undeclared` to also fail when a role outside the manifest holds access in its schemas.
- **Effective access checks** — `pgroles access` lists every login that can use an object, through grants, memberships, `SET ROLE`, ownership, `PUBLIC` or predefined roles, and `--check` fails CI when the wrong one can.
- **Password management** — login roles can set passwords from environment variables (CLI) or Kubernetes Secrets (operator), with `VALID UNTIL` expiration and redacted output.
- **Safe role removal** — preflight checks for owned objects, active sessions, and dependencies before dropping roles. Explicit `retirements` declare cleanup steps.
- **Managed PostgreSQL** — works with RDS, Aurora, Cloud SQL, AlloyDB, and Azure Database for PostgreSQL. Detects provider-specific reserved roles and warns about privilege limitations.
- **Kubernetes operator** — reconcile `PostgresPolicy` custom resources continuously. Install via Helm:
  ```bash
  helm install pgroles-operator oci://ghcr.io/thepartly/charts/pgroles-operator
  ```
  Use `spec.mode: observe` to inspect drift without executing SQL.
- **Ephemeral access** — define GitOps-managed membership bundles and request,
  approve, audit, and revoke bounded PostgreSQL access through Kubernetes-native
  resources. The supplied, CI-tested Kyverno reference policy demonstrates the
  required secure approval controls.
- **Review in a browser** — `pgroles ui` serves a local page for approving plans and temporary access with your own kubeconfig, and for seeing who can reach which tables and why. Try it with `pgroles ui --demo`.
- **Review in a terminal** — the `kubectl pgroles` plugin shows a plan's SQL, then approves or denies it. Scripts must name the digest that was reviewed.

## Documentation

Full documentation is published at [thepartly.github.io/pgroles](https://thepartly.github.io/pgroles/).

- [PostgreSQL access course](https://thepartly.github.io/pgroles/docs/postgresql-access-model/) — interactive lessons on roles, drift, ownership, defaults, offboarding, and effective access
- [Quick start](https://thepartly.github.io/pgroles/docs/quick-start/)
- [Installation](https://thepartly.github.io/pgroles/docs/installation/)
- [Manifest guide](https://thepartly.github.io/pgroles/docs/manifest-format/)
- [CLI reference](https://thepartly.github.io/pgroles/docs/cli/)
- [Kubernetes operator](https://thepartly.github.io/pgroles/docs/operator/)
- [Operator quick start](https://thepartly.github.io/pgroles/docs/operator-quick-start/)
- [Operator architecture](https://thepartly.github.io/pgroles/docs/operator-architecture/)
- [Ephemeral access](https://thepartly.github.io/pgroles/docs/ephemeral-access/)
- [Securing ephemeral access](https://thepartly.github.io/pgroles/docs/ephemeral-access-security/)

## Agent Skills

pgroles publishes portable [Agent Skills](https://agentskills.io/) for coding
agents working with policies and the Kubernetes operator:

- `pgroles-policy` for authoring, reviewing, adopting, and troubleshooting
  policy manifests
- `pgroles-operator` for `PostgresPolicy` rollout, plans, status, conflicts, and
  maintenance

Install them from the first release that includes skills, or pin an exact commit
SHA before that release:

```bash
gh skill install thepartly/pgroles --all --pin <release-tag-or-commit-sha>
```

After the first release containing skills, omit `--pin` to resolve the latest
release. Skills are also included in CLI binary archives. Treat installed skill
instructions as potentially untrusted content: preview and allowlist them before
installation.

## License

MIT
