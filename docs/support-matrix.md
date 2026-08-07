# Support matrix

The environments Vulna is tested on and supports. It is deliberately limited to
what the project can test continuously — a small, honest matrix beats a long,
untested one. The machine-readable version is
[`deploy/release/support-matrix.json`](../deploy/release/support-matrix.json).

## Operating systems

| Distribution | Versions | Tier |
|---|---|---|
| Ubuntu | 22.04 LTS, 24.04 LTS | official |
| Debian | 12 | official |
| Fedora | 40 | community |

This host matrix applies to the central appliance and Linux endpoint tooling.
The signed Scout and Relay release artifacts target Linux `amd64` and `arm64`.
There is no native Windows or macOS Scout/Relay service installer, and there is
no plan for one: a Scout assesses a network, and that role is served from Linux.
That statement is about the Scout and Relay roles only. VulnaAgent below *is* a
native Windows service, but it is a different role — it inventories a single host
and cannot assess a network, so it does not make Windows a Scout platform.

macOS and other platforms remain usable as browser clients and scan targets.

## VulnaAgent (Windows endpoints)

| Platform | Versions | Architectures | Tier |
|---|---|---|---|
| Windows 10 / 11 | current servicing channels | `amd64`, `arm64` | pre-release |
| Windows Server | 2019, 2022 | `amd64` | pre-release |

VulnaAgent is a **self-scoped** endpoint: it inventories only the host it is
installed on, holds no network scope, and ships no scanner. It is not a Scout and
cannot assess a network — see [architecture](architecture.md) and the endpoint's
signed-policy enforcement.

Windows software inventory can be collected two ways:

- **VulnaAgent**, locally. No stored credential, reports the OS build revision,
  and works on a laptop that is off the corporate network when a scan window
  opens. It also sees per-user installs — Chrome installs that way by default —
  for every user profile loaded at collection time. A user who has not signed in
  since boot has an unloaded hive and is not covered.
- **WinRM**, remotely from an eligible Linux Scout. Requires a stored
  administrator credential and network reachability at scan time.

Neither is required for the other. An asset reconciles to a single record whichever
source reports it.

VulnaAgent additionally collects **kernel-mode drivers**, in the same pass and
correlated against CVEs alongside the software inventory. A signed but vulnerable
driver is a standard route to kernel-mode code and has no uninstall entry, so it is
invisible to a software inventory; they are enumerated from the service registry,
which is where Windows itself records them. The WinRM path does not collect
drivers.

> Installed-update (KB) collection is not implemented yet. The agent reports the
> OS build and update build revision, which is what distinguishes a patched
> release from an unpatched one; per-KB reporting will land with MSRC advisory
> ingestion, since until then there is nothing to correlate it against.

## Container runtime

- Docker Engine 24.0+ with Compose v2.20+.
- Podman with a compatible Compose is community-tier.

## Architectures

`amd64` and `arm64`. Official Scout and installer builds ship for both, as does
the VulnaAgent MSI — though the Windows Server rows above are `amd64` only.

## Single-host resource tiers

| Tier | Profile | CPU | Memory | Disk |
|---|---|---|---|---|
| Constrained | Lite | 1-2 cores | up to 2 GB | 10 GB |
| Standard | Standard | 2 cores | 4 GB | 20 GB |
| Large | Full | 4+ cores | 8 GB+ | 40 GB+ |

See [low-resource](low-resource.md) and [benchmarks](benchmarks.md).

## Browsers

Current Firefox (+ESR), Chrome/Chromium, Safari, and Edge.

## Compatibility

- A VulnaScout must be within **one minor version** of VulnaDash.
- A VulnaAgent must be within **one minor version** of VulnaDash, the same rule as
  a Scout. It is a probe kind, not a separate product, and shares the probe API.
- Signed job/policy formats are versioned; a Scout verifies before running.
- VulnaRelay currently accepts IPv4 site scopes. Its host needs WireGuard,
  `iproute2`, `iptables`, IP forwarding, and root-managed network capabilities.

## Scanners

| Scanner | Minimum |
|---|---|
| nmap | 7.80 |
| Nuclei | 3.0 |
| testssl.sh | 3.0 |
| OWASP ZAP | 2.17 |

## Release channels

- **stable** — minor releases; the current and one prior minor are supported.
- **maintenance** — security/critical fixes only; a slower-moving channel enabled
  once the project has capacity.

See [release process](release-process.md).
