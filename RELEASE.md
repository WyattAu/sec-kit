# Releasing sec-kit

First release lane for the three sec-kit crates. The crates are publish-ready
(metadata, readmes, docs.rs config, intra-kit `path` + `version` deps); the
remaining step is the owner's publish, which must happen in dependency order
because crates.io verification cannot resolve a dependency that is not yet
published (first-release chicken-and-egg).

## Publish order

| # | Crate | Requires already on crates.io |
|---|-------|-------------------------------|
| 1 | `sec-graph` | `math-graph` (published) |
| 2 | `sec-inventory` | `sec-graph` |
| 3 | `sec-reach` | `sec-graph`, `sec-inventory` |

## Checklist

Prerequisites: `cargo login` with a crates.io token, clean `main`, all gates
green (`cargo fmt --check`, `cargo clippy`, `cargo test`).

For each crate, in the order above:

1. Dry-run gate (must pass before publishing):
   ```sh
   cargo publish --dry-run -p <crate> --allow-dirty
   ```
2. Publish:
   ```sh
   cargo publish -p <crate>
   ```
3. Verify before moving to the next crate:
   - the crates.io index shows the version:
     `cargo search <crate>` (or `curl -s https://crates.io/api/v1/crates/<crate> | head -c 400`)
   - the next crate's dry-run passes:
     `cargo publish --dry-run -p <next> --allow-dirty`
   - the docs.rs build for the crate succeeds (check
     `https://docs.rs/<crate>` after a few minutes).
4. Tag the crate release (optional, one tag per crate):
   `git tag <crate>-v0.1.0 && git push origin <crate>-v0.1.0`

## Notes

- Index propagation can lag; if the next dry-run still says
  `no matching package named '<dep>' found`, wait a minute and retry.
- Never publish with `--allow-dirty`; it is only for local dry-runs.
- The workspace version is `0.1.0` in `Cargo.toml` (`[workspace.package]`);
  bump it once, and all three crates move together.
- `sec-graph` is the only crate whose dry-run passes today; `sec-inventory`
  and `sec-reach` fail only on the not-yet-published dependencies above.
