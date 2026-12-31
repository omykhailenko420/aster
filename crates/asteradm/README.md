# asteradm

`asteradm` is a command-line utility for Aster administration.

## Subcommands

- `node` — manage local node state.
  - `init` — create node identity keys and an API token.
  - `inspect` — show a stopped node's store summary.
- `mission` — manage a mission authority.
  - `init` — generate a mission root secret or use `--init-ledger` to create an empty ledger for an existing authority.
  - `issue` — record issuance and export a bundle with `--out`. Repeat a label to verify the export or use `--replace-identity` with a fresh path.

## Build

Run from the repository root:

```sh
cargo build -p asteradm
```

## Usage

See the manual pages for commands and options. View them from the repository root:

```sh
man -l crates/asteradm/man/asteradm.1
man -l crates/asteradm/man/asteradm-node.1
man -l crates/asteradm/man/asteradm-mission.1
```
