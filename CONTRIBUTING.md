# Contributing to vaulthound

Thanks for helping. vaulthound is a security tool, so the bar is:
**proof, not claims.** A feature is not done until its denial paths
are tested, not just its happy path.

## Ground rules

- **Authorized use only.** Do not test against systems you do not own
  or have written permission to test. Demo targets in this repo are
  local fixtures you run yourself.
- **No fake success.** Unimplemented tools stay `Planned` in
  `src/tools.rs`, are not advertised by MCP `tools/list`, and return
  a ledgered denial when called. Never stub a handler to return ok.
- **Honest status.** If code has only compile-checked (for example
  the Windows skeleton), say so in code comments, README and docs.
  Performance numbers need a measurement in the same change.
- **Denials are ledgered.** Every gateway decision, including
  refusals, goes through the signed ledger. Ledger details must never
  contain file contents, tokens, or real target addresses.
- **Secrets stay out of the tree.** No tokens, keys, engagement
  configs or state files in commits. Test fixtures must be obviously
  fake.

## Development

```sh
cargo test                                        # unit + integration + adversarial
cargo check --target x86_64-pc-windows-gnu        # Windows skeleton compile-check
```

The adversarial harness needs bubblewrap with unprivileged user
namespaces on Linux. If your environment forbids them, say so in the
PR instead of skipping silently — CI runs the full suite.

## Adding a mediated tool

1. Add/confirm the registry entry in `src/tools.rs` with risk class
   and hard constraints.
2. Implement the handler behind the rule engine / path policy, with
   size and rate caps where relevant.
3. Ledger allow and deny, with agent-safe detail strings.
4. Tests: happy path, at least one denial path, and the registry
   status test updated.
5. Only then flip the status to `Implemented` — that is what makes
   MCP `tools/list` advertise it.

## Pull requests

Keep changes focused, explain the threat each check addresses, and
include test output. For isolation bypasses, do not open a public
issue or PR description with exploit details — see
[SECURITY.md](SECURITY.md).
