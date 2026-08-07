# Vulna Architecture

This document gives a high-level overview of the current Vulna architecture. The
security rationale and historical design decisions live in the
[Architecture Decision Records](adr/).

## Overview

Vulna is a distributed platform with a central appliance (**VulnaDash**), an
auto-enrolled local **VulnaScout**, and optional remote endpoints. A remote
VulnaScout runs scanners at its site. A **VulnaRelay** runs no scanners; it
provides a constrained WireGuard path so the appliance's local Scout can assess
an approved remote network. A **VulnaAgent** is a Windows endpoint service that
inventories only the machine it runs on — installed software, kernel-mode
drivers, and the OS build — which VulnaDash correlates against known CVEs. It
holds no network scope and ships no scanner, so it complements a Scout rather
than replacing one.

Scouts and Agents initiate all control communication outbound over HTTPS with
mutual TLS; the orchestrator never opens a management connection to either and
never sends an arbitrary command. Relays use an mTLS control channel plus a
WireGuard tunnel.

```text
                         ┌──────────────┐
                         │  Web Browser │
                         └──────┬───────┘
                                │ HTTPS
                                ▼
┌────────────────────────────────────────────────────────────────────┐
│                    Vulna central appliance                          │
│                                                                     │
│  Caddy ─▶ Web/API ─▶ PostgreSQL tasks/data ─▶ scheduler + workers   │
│              │              │                     │                 │
│       identity/RBAC    reports + evidence      CVE intelligence     │
│              │                                    │                 │
│              └──────── local Scout + scanners ────┘                 │
│                              │                                      │
│                  central Relay egress controller                    │
└──────────────────┬───────────┴────────────────────┬─────────────────┘
                   │ outbound HTTPS + mTLS          │ WireGuard
          ┌────────┴────────┐                       ▼
          ▼                 ▼                  VulnaRelay
   remote Scout A    remote Scout B                 │
   signed policy     signed policy             approved site LAN
   scanner plugins   scanner plugins
          │                 │
   approved LAN A     approved LAN B
```

An Agent hangs off the same outbound mTLS control channel, but terminates at a
single host rather than a LAN, so it is drawn separately:

```text
┌──────────────────────────────────────┐
│  Windows endpoint                    │
│                                      │        ┌────────────────────────┐
│  VulnaAgent service (LocalSystem) ───┼───────▶│  Vulna central         │
│         │ writes status.json         │        │  appliance             │
│         ▼                            │        │                        │
│  vulnatray.exe (user session)        │        │  signed self-scope,    │
│  reads status only; sends nothing    │        │  CVE correlation       │
└──────────────────────────────────────┘        └────────────────────────┘
      outbound HTTPS + mTLS to :8443; no inbound port on the endpoint
```

## Components

### VulnaDash (`dash/`)

- **backend/** — FastAPI application exposing the REST API, authentication and
  RBAC, the job scheduler, findings database access, CVE intelligence
  (VulnaWatch), reporting controls (VulnaReport), and workflow orchestration.
  Backed by PostgreSQL (SQLAlchemy 2.x + Alembic migrations) and Redis caching.
- **frontend/** — React + TypeScript single-page app (Vite) providing the
  dashboard, sites, appliances, scans, assets, findings, CVE intelligence,
  inventory, remediation, reports, identity, integrations, and administration
  pages. Routes and API reads are permission- and site-aware.

The scheduler and worker are dedicated processes built from the API image. They
coordinate through PostgreSQL-leased tasks and advisory-lock leader election; no
periodic loop runs inside the web process. See
[Durable scheduler and worker](background-tasks.md).
The worker shares the API's persistent signing-key and report/evidence volumes so
scheduled jobs retain the same trust identity and artifacts survive restarts.

Asset context is organization-owned and independent from authorization. Normalized
tags and bounded JSON-AST group rules produce materialized, explainable membership;
one shared resolver applies finding → asset → group → site → department ownership.
Permission and site predicates govern every inventory and report query. See
[Asset context, groups, and ownership](asset-context.md) and
[ADR 0041](adr/0041-asset-context-groups-ownership.md).

Finding priority is produced by an organization-selected immutable risk-profile
version. Each calculation appends its normalized inputs, factor contributions, and
input hash; the four friendly buckets are derived from the resulting `0–100` score.
Remediation units auto-group exact keys only, while fuzzy proposals require explicit
review. Bounded finding decisions are evidence-backed and expire through the durable
worker sweep. See [Explainable risk and remediation](explainable-risk.md) and
[ADR 0042](adr/0042-explainable-risk-remediation.md).

Authenticated inventory resolves one purpose-bound credential per protocol through
asset → group → tag → network → site → preset precedence. A signed job carries only
an authenticated ciphertext envelope bound to its id, expiry, and one opted-in
Scout's enrollment X25519 key. The Scout decrypts after its normal policy/scope
checks and runs fixed read-only SSH or WinRM collectors without persisting secret
material. See [Authenticated inventory](authenticated-inventory.md) and
[ADR 0043](adr/0043-authenticated-inventory-credentials.md).

Remediation deadlines are immutable calculations selected by uniquely prioritized,
first-match SLA policies, with append-only exception, pause/resume, breach, and
completion history. External tickets sit behind an idempotent adapter contract:
the API commits the finding first, then the durable worker sends only selected
fields and persists the remote outcome independently. See [Remediation SLAs and
ticket synchronization](sla-ticketing.md) and [ADR 0044](adr/0044-sla-ticket-sync-boundary.md).

Passive inventory connectors expose a read-only provider contract and feed an
append-only observation ledger. Deterministic reconciliation materializes current
source links while keeping every merge reversible; lifecycle events and daily
aggregates power permission-scoped analytics and report templates. See
[Inventory intelligence](passive-inventory.md) and
[ADR 0045](adr/0045-passive-inventory-reconciliation.md).

### VulnaScout (`scout/`)

A single statically linked Go binary deployed as a systemd service, container,
or appliance image. It enrolls with the orchestrator (CSR → client certificate),
polls for signed jobs, enforces its signed local policy independently, runs
scanner plugins in isolated child processes with resource limits, and uploads
results in resumable chunks. Local durable state lives in SQLite.

The same source tree builds four binaries: `vulnascout` and three scanner-free
entrypoints — `vulnarelay`, `vulnaagent`, and `vulnatray`.

`vulnarelay` enrolls with a site-bound token, holds an mTLS control certificate and
its WireGuard private key, reconciles approved/denied routes, and reports tunnel
health. It never receives scanner credentials or job-signing private keys. See
[VulnaRelay](relay.md).

### VulnaAgent

`vulnaagent` is the Windows endpoint build, installed as a Windows service running
as LocalSystem. It collects only what the host reports about itself: installed
software from the machine-wide `HKLM` 64-bit and 32-bit registry views plus the
per-user hives enumerated through `HKEY_USERS`, kernel-mode drivers, and the OS
build. VulnaDash correlates that inventory against known CVEs. LocalSystem is
required because machine-wide install state and OS build state are not readable
otherwise; that privilege is the reason the Agent launches no child processes and
ships no scanner.

An Agent is a third probe kind alongside `scout` and `relay`. The kind is fixed by
the enrollment token, or by the server for an interactively approved endpoint, and
is never chosen by the endpoint. Its signed policy carries `target_mode: "self"`:
zero CIDRs, no scanner, no child processes, loopback only. A network scan job
dispatched to an Agent is refused outright rather than clamped.

`vulnatray` is a separate process out of necessity, not preference. The service
runs in session 0, which has no desktop and therefore cannot draw a
notification-area icon at all. The tray runs in the logged-in user's session and
only reads the `status.json` file the service publishes; it holds no credential and
sends the service nothing, so it is not a path back into the service.

Agent state lives in `%ProgramData%\Vulna\agent` (enrollment material, cached
policy, result queue, `status.json`, and any pending enrollment request); binaries
live in `%ProgramFiles%\Vulna\Agent`. Windows packaging is in
`scout/packaging/windows/`. Windows support is pre-release: the MSI builds only on
Windows with the WiX toolset and has not been built or exercised end to end. See
[VulnaAgent](agent.md).

### Supporting components

- **watch/** (VulnaWatch) — CVE/KEV/EPSS synchronization and matching workers.
- **verify/** (VulnaVerify) — asset identity, finding correlation, remediation,
  and verification-rescan logic.
- **forge/** (VulnaForge) — scanner plugin SDK, manifest and parser contracts.
- **pulse/** (VulnaPulse) — Prometheus/Grafana observability (optional profile).
- **lab/** (VulnaLab) — isolated integration/demo environment.
- **shared/** — versioned JSON Schemas (job, result, plugin, policy) and examples.

## Scout communication model

Vulna uses a **pull model** rather than an always-open command channel:

1. The probe sends periodic heartbeats (`POST /api/v1/probes/{id}/heartbeat`).
2. The probe polls for work (`POST /api/v1/probes/{id}/jobs/next`) and receives
   either nothing or a signed job envelope.
3. The probe validates the signature, expiry, and local policy before executing.
4. Results are uploaded in chunks (`POST .../jobs/{job_id}/results`) with content
   hashes; the server acknowledges durable receipt.

## Relay communication model

1. An administrator explicitly enables Relay mode and creates a site-bound,
   single-use enrollment command.
2. The endpoint enrolls over the mTLS control listener and receives its tunnel
   address, central public key, endpoint, and scoped routing configuration.
3. The central egress controller materializes only enrolled, current, non-killed
   peers and their approved/denied ranges into WireGuard and firewall state.
4. The Relay applies matching forwarding and NAT rules toward its site LAN.
5. Relay-backed jobs are dispatched only to the configured central Scout. Traffic
   is permitted only while both policy layers allow the target and the tunnel is
   up.

## Agent communication model

An Agent reuses the Scout's pull model unchanged — outbound-only mTLS to the
appliance's listener on port `8443`, no inbound port on the endpoint — with one
enrollment pre-step and a narrower scope:

1. Enrollment is either token-driven, or a request the endpoint submits and an
   administrator approves. On the second path the endpoint generates its key pair
   and CSR locally, records a pending request, and the installer finishes without
   waiting; the service does the waiting, across reboots if necessary.
2. The tray shows a verification code derived from the public key inside that CSR.
   An administrator matches it against the pending entry in VulnaDash and approves,
   which certifies that exact key. The self-reported hostname shown beside it is a
   hint and is never evidence. This path exists only on a site that has set
   `allow_open_enrollment`.
3. From there the loop is the Scout's: heartbeat, poll for a signed job, validate
   signature, expiry, and local policy, then upload results in hashed chunks.
4. The signed policy is `target_mode: "self"`, so there is no network scope to
   approve and no target to authorize; a scan job is refused rather than narrowed.
5. VulnaDash dispatches agent inventory on a fleet-wide cadence — every 720 minutes
   by default — as well as on demand.

## Defense in depth

Every job is validated in the web app, in the API, in the scheduler, at signing
time, on receipt by the probe, before each scanner stage, and before following
any redirect or discovered target. See [`threat-model.md`](threat-model.md).

## Technology choices

Summarized here; rationale lives in [`adr/0001-initial-architecture.md`](adr/0001-initial-architecture.md).

| Area | Choice |
|---|---|
| Backend | Python 3.12+, FastAPI, SQLAlchemy 2.x, Alembic, Pydantic |
| Queue | PostgreSQL leased tasks + advisory-lock scheduler election |
| Database | PostgreSQL |
| Frontend | React, TypeScript, Vite, TanStack Query/Table |
| Probe | Go (single static binary), SQLite local state |
| Windows agent | Go service (LocalSystem) plus a separate user-session tray process, packaged as an MSI built with WiX |
| Reverse proxy | Caddy |
| Reporting | Jinja2 + WeasyPrint |
| Job authenticity | Ed25519 signatures |
| Probe transport | Periodic HTTPS polling with mTLS |
