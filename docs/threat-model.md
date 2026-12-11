# Threat model

## Assets
Real target addresses/hostnames, the engagement scope, the vault mapping
(handle ↔ real endpoint), evidence, quarantine contents, the ledger and its
signing seed, and the integrity of the scope decision itself.

## Adversaries
1. **The agent itself** (curious, confused, or prompt-injected): has bash,
   read, and write tools; will try to read state, enumerate processes and
   environment, and connect directly.
2. **The target**: returns hostile output containing instructions for the
   agent, role tokens, bidi/zero-width characters, and envelope escapes.
3. **A later editor of the record**: modifies the ledger after the fact to
   hide an out-of-scope action.

## Why MCP-only isolation fails adversary 1
An MCP proxy controls what its own tools return. It does not control the
agent's other tools. If the agent runs on the same machine with file/shell
access, the engagement file, vault, and ledger are ordinary files it can
read, and the target is an ordinary address it can connect to. Scope,
budgets, scrubbing, and audit are all bypassed in one `cat`. This is not a
bug in any one implementation; it is the layer the control sits at.

## Vault Hound boundaries
- **Mount namespace**: state/config/evidence/quarantine are not bind-mounted
  into the sandbox at all. There is no path to them, no permission to deny —
  they do not exist in the agent's filesystem view. Only `/usr`, `/lib`,
  `/lib64` (read-only), an empty tmpfs `/tmp` and `/proc`, one writable
  `/workspace`, the client binary, and the gateway socket are present.
  The sandbox root is remounted read-only.
- **Network namespace**: unshared, with no interfaces the agent can use.
  Direct TCP to the target or internet and DNS resolution fail in the
  kernel, not in application code.
- **User/pid/ipc/uts namespaces**: unshared; the agent runs as uid 1000 in
  its own user namespace, sees no host processes (empty `/proc`), and gets a
  cleared environment containing only `PATH`, `HOME=/workspace`, and
  `VH_SOCKET`.
- **The socket is the only channel**, and the gateway treats every request
  as hostile: unknown tools, real addresses as handles, bad paths, and
  non-GET/HEAD methods are denied and ledgered; scope, window, budget,
  rate, and kill switch are checked before any connection; the gateway —
  never the agent — opens the TCP connection.
- **Quarantine**: instruction-like target output is withheld whole. This is
  containment with a known limit: pattern matching cannot prove a negative
  about every possible injection. The `<untrusted>` envelope, virtualization,
  and operator evidence store are the other layers; do not treat clean output
  as trusted instructions.
- **Signed ledger**: hash chain + Ed25519 per entry, seed only in the
  operator state directory (mode 0600). Verification is offline with the
  public key. This detects edits/deletions/reordering; it does not stop an
  operator with the seed from forging a whole new ledger — keep a copy of
  `ledger.pub` and periodic ledger snapshots off the machine for that.

## Out of scope / residual risk
- A kernel or bubblewrap escape. Keep the host patched; run the gateway and
  sandbox on a dedicated engagement machine/VM for real work.
- Side channels (timing, response sizes) can leak coarse information.
- The operator can always read everything; Vault Hound constrains the agent,
  not the human who authorized the engagement.
- Windows: no isolation claim is made yet. See windows.md.
