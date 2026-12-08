# Legacy designs (not the final path)

This directory keeps obsolete/experimental components so they do not look like
the current architecture.

- `controller/`: central random assignment. It returns the full three-hop path
  to the client and must not be used in the final design.
- `run_cluster.sh`: demo for the central controller path.

Deleted earlier (recover from git history if needed):
- `internal/assign` board / route blob / telescoping prototypes;
- `cmd/assignsim`, `cmd/tunnelsim`.

The current assignment direction is `internal/torpath`:
temporary public-key matrix + path lookup + 2-of-3 AS seed shares.
