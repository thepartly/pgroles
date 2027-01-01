# pgroles-cli

Terraform-style roles and grants for PostgreSQL. Declare who can access what in
YAML, review the exact SQL, then apply it. When someone grants access by hand,
the next diff shows it and how to undo it. See the
[project README](https://github.com/thepartly/pgroles#readme) for a demo.

Installing this crate provides the `pgroles` binary for declarative PostgreSQL
role management, and the `kubectl pgroles` plugin for deciding the operator's
plans.

## Install

```bash
cargo install pgroles-cli
```

## Commands

- `pgroles validate`
- `pgroles diff`
- `pgroles plan`
- `pgroles apply`
- `pgroles inspect`
- `pgroles generate`

## Operational Notes

- Best with PostgreSQL 16+, with adaptive support for PostgreSQL 14+
- `diff` can be used as a CI drift gate via `--exit-code`
- `generate` is intended for brownfield adoption of existing databases
- Destructive role drops should use explicit `retirements`

## Documentation

- Project README: <https://github.com/thepartly/pgroles>
- CLI docs: <https://github.com/thepartly/pgroles/tree/main/docs/src/pages/docs/cli.md>
- Manifest reference: <https://github.com/thepartly/pgroles/tree/main/docs/src/pages/docs/manifest-reference.md>
