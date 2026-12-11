# Security policy

vaulthound is a security boundary tool. A bypass — the agent reading
state, learning a real endpoint, connecting outside scope, writing
outside the workspace, or tampering with the ledger undetected — is
the most serious class of bug in this project.

## Reporting a vulnerability

Please **do not open a public issue** for isolation bypasses.
Use GitHub's private vulnerability reporting for this repository
(Security tab → "Report a vulnerability") if available. Include:

- the boundary you crossed (sandbox, scope engine, path policy,
  quarantine, ledger, MCP auth, Windows layer),
- exact steps or a minimal proof of concept against a local demo
  target you own,
- version/commit and platform (Linux distribution, or Windows
  edition/build for the Windows skeleton).

You can expect an acknowledgement and, once a fix is ready, a
coordinated disclosure with credit if you want it.

## Scope notes

- The Windows machine layer is a compile-checked skeleton and is
  **not runtime-tested**; reports against it are welcome as design
  review, but it must not be relied on as a boundary yet.
- Quarantine pattern matching is containment, not a guarantee
  against every prompt injection; a novel phrasing that slips through
  is a hardening report, while an envelope escape or virtualization
  failure is a vulnerability.
- Kernel/bubblewrap escapes are out of scope for this project, but
  tell us anyway if vaulthound's configuration makes one easier.
