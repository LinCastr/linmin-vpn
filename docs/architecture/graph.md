# Dependency graph checkpoints

Produced with `graphify update .` (structural extraction, no model involved). The
graph itself is regenerated on demand and not committed.

| Checkpoint | Files | Nodes | Edges | UI modules that touch Wine |
|---|---|---|---|---|
| v0.1.5, before the split | 25 | 548 | 1069 | `main`, `pipe`, `setup`, `vpn` |
| after the managed runtime and tray cleanup | 48 | 910 | 1949 | none |
| v0.2.0 | 81 | 1384 | 2919 | none |

The code grew because it now does what the AppImage's shell scripts, a root helper
and the user's own firewall commands did before.

Findings on v0.1.5 that shaped the split:

- `main()` was the second most connected node (35 edges). It called into
  `vpn::wine_env`, `pipe::Client` and `setup::ensure_relay`, so the window owned
  the Wine session.
- The launcher's environment was recovered by scanning `/proc` for `run.sh`.
- Three wrappers stood between the UI and an `ip` command: the AppImage's
  `AppRun`, `run.sh`, and a fake `sudo` that forwarded to `pkexec`.

After the split, counting edges between directories:

- `src/` (the front end) reaches `linmin-ipc` and nothing else of ours, and neither
  do the supervisor and `linmin-vpnd` reach each other. The graph lists five edges
  that say otherwise. All are name collisions, such as zbus' `Value` with
  `proto::Value`. Cargo settles it: `cargo tree` shows that each of the three depends
  on `linmin-ipc` at most, and `linmin-vpnd` not even on that.
- `linmin-ipc` has no edge to either side.
- The host shares three things with the rest of the supervisor: the message types
  in `host/proto.rs`, the prefix layout, and the interface's name and index.
- `launcher.rs`, `data/sudo-shim`, the `/proc` scans and the polkit agent search
  are gone. The compiler reports no unused code in any crate, with no `allow`
  attributes to silence it.
