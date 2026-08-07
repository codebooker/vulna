# Packaging policy

Vulna keeps a small, testable set of official packages and welcomes community
packaging — as long as it is clearly labeled and never masquerades as official.

## Tiers

- **Officially maintained** — built, signed, and tested by the project (the
  `vulna` installer, the single-host Compose overlay, the official Scout/relay
  images). These pass the full [release qualification](release-process.md),
  including upgrade, rollback, backup, and restore.
  The **VulnaAgent Windows MSI** belongs to this tier by intent but does not yet
  meet it: Windows support is pre-release, the MSI has never been built, and it
  is not in the release pipeline. Until it is built, signed, and qualified on a
  real image, treat it as unverified — see
  [`scout/packaging/windows/README.md`](../scout/packaging/windows/README.md).
- **Community-maintained templates** — deployment recipes contributed by the
  community for environments the project does not test continuously. They may be
  linked from the docs but are marked community-tier and are not covered by the
  release gate.
- **Experimental examples** — illustrative only; not for production.

A community template **cannot be presented as officially supported** unless it
meets the same upgrade and recovery tests as official packages.

## Security requirements for any packaging

Convenience must not weaken the security model. Packaging (official or community)
**must not** require:

- privileged containers,
- host filesystem access beyond the documented data/keys volumes,
- host networking, or
- Docker socket access beyond the documented Scout/scanner boundary.

Third-party templates **must not** silently replace the signed official images.
Pull official images by their signed reference; verify signatures and checksums.

### Windows service packaging

The same rule — convenience must not weaken the security model — applies to the
VulnaAgent MSI, but the constraints are different because there is no container
boundary to lean on:

- The service runs as **LocalSystem**, because reading machine-wide uninstall
  keys and OS build state requires it. Packaging must not widen what that
  privilege reaches: the agent launches no child processes, ships no scanner,
  and its signed policy is `target_mode: "self"` with no CIDRs.
- The tray companion runs as the logged-in user and is **read-only**. It reads
  the status file the service publishes and sends the service nothing, so a
  standard user gains nothing by running it.
- Enrollment material is never baked into the package. A token is supplied as an
  MSI property at deployment time so one package can be staged on a share.
- A releasable package must be **Authenticode-signed** with `signtool`. An
  unsigned MSI leaves an endpoint no way to tell a genuine package from a
  substituted one; unsigned builds are for development only.

## Reference deployment recipes

Supported reference deployments (VM or container) where the security model is
supportable:

- **Single host (Docker Compose)** — the default; see
  [installation](installation/README.md) and
  [`deploy/single-host`](../deploy/single-host/README.md).
- **Distributed Scouts** — a central VulnaDash with Scouts per site; see
  [deployment](deployment.md).
- **VulnaRelay (advanced, opt-in)** — thin-site tunnel; see [relay](relay.md).

Each recipe uses non-privileged containers and keeps data ports private.

There is **no reference recipe for Windows endpoints yet.** VulnaAgent is
deployed by the MSI rather than by a deployment recipe, and the package itself is
still unbuilt, so there is nothing to qualify. Until there is, follow
[`scout/packaging/windows/README.md`](../scout/packaging/windows/README.md) for
building and deploying it, and treat the result as pre-release.
