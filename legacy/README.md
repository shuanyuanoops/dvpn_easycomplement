# Legacy designs (not the final path)

This directory keeps obsolete/experimental components so they do not look like
the current architecture.

- `controller/`: central random assignment. It returns the full three-hop path
  to the client and must not be used in the final design.
- `registry/`: the old central relay directory used only by `legacy/controller`.
  The main client no longer has `-controller`.

Deleted earlier (recover from git history if needed):
- `internal/assign` board / route blob / telescoping prototypes;
- `cmd/assignsim`, `cmd/tunnelsim`.

The current assignment direction is `internal/torpath`:
temporary public-key matrix + path lookup + 2-of-3 AS seed shares.

## Legacy transport

- `client/`, `relay/`, `tlsgate/`, `sink/`: old fixed-path UDP/TUN/TLS transport.
- `run_*.sh`: old demos (local, multi, NAT, TLS, ECH, usage, TUN lab).
- These scripts build from `legacy/...`, not `cmd/...`.
