# Dependency graph checkpoints

Produced with `graphify update .` (structural extraction, no model involved). The
graph itself is regenerated on demand and not committed.

| Checkpoint | Files | Nodes | Edges | UI modules that touch Wine |
|---|---|---|---|---|
| v0.1.5, before the split | 25 | 548 | 1069 | `main`, `pipe`, `setup`, `vpn` |

Findings on v0.1.5 that shaped the split:

- `main()` was the second most connected node (35 edges). It called into
  `vpn::wine_env`, `pipe::Client` and `setup::ensure_relay`, so the window owned
  the Wine session.
- The launcher's environment was recovered by scanning `/proc` for `run.sh`.
- Three wrappers stood between the UI and an `ip` command: the AppImage's
  `AppRun`, `run.sh`, and a fake `sudo` that forwarded to `pkexec`.
