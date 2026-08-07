# Terminology

Plain-English translations of the scanner and vulnerability language Vulna uses.

## Core concepts

- **Asset** — a device or host Vulna has seen on your network (identified by IP,
  hostname, or MAC). "198.51.100.10" is an asset.
- **Service** — something listening on an asset, like a web server on port 443 or
  SSH on port 22.
- **Finding** — a specific issue on an asset or service: a weak protocol, a
  missing patch, an exposed admin page. Findings have a severity and a status.
- **Scope** — the network ranges you have approved for assessment. Nothing is
  scanned outside an approved scope.
- **Appliance** — the central Vulna installation: dashboard, API, database,
  workers, reports, and a bundled local Scout.
- **Scout** — an endpoint that runs scanner stages at its location and
  independently enforces its signed local policy. A Scout assesses the networks
  approved for it, not the host it runs on. It is a different thing from an
  Agent, below; the two words are not interchangeable in Vulna.
- **Relay** — a scanner-free WireGuard endpoint. The appliance's central Scout
  scans an approved remote network through the Relay tunnel.
- **Agent** — VulnaAgent: a Windows service and a companion tray program
  installed on one PC, laptop, or server. It inventories that machine's installed
  software (machine-wide and per-user), its kernel-mode drivers, and its OS build,
  and uploads them for CVE correlation. It holds no network scope, runs no
  scanner, and can only assess the host it is installed on. A network scan job
  sent to an agent is refused. Windows platforms are pre-release.
- **Endpoint kind** — which of the three roles an endpoint has: `scout`, `agent`,
  or `relay`. The kind is fixed by the enrollment token, or by the server when a
  pending request is approved. An endpoint never chooses its own kind, so a
  machine cannot enroll as an agent and then claim network scope.
- **Enrollment request** — a machine waiting for an administrator to approve it.
  It is created when a machine enrolls interactively rather than with a token.
  A request authorizes nothing: an endpoint is dispatched no work until it is
  approved, and an approved agent's scope is still only its own host. Requests
  are capped per site and expire.
- **Verification code** — the short code (for example `96BC-4F3E`) that the
  enrolling machine displays and the approver matches before approving. It is
  derived from the public key inside that machine's certificate signing request,
  so approving the code certifies that exact key. The hostname shown beside it is
  self-reported and proves nothing on its own.
- **Preset** — a named, safe bundle of scan stages (for example "Standard" or
  "Fragile / IoT Safe"). You pick an outcome, not scanner flags.
- **Authenticated inventory** — read-only software and OS collection over SSH or
  WinRM using a write-only credential vault and an explicitly opted-in Scout.
- **Passive inventory** — observations imported from an existing source such as
  a directory, cloud inventory, network controller, DNS, vCenter, or CSV.

## Severity and priority

- **Severity** — how bad the issue is in the abstract: info, low, medium, high,
  critical.
- **Priority** — what Vulna suggests you do about it now: **fix now**, **plan**,
  **watch**, or **informational**. Priority combines severity with confidence,
  exposure, exploitation intelligence, and organization policy.
- **KEV (Known Exploited Vulnerability)** — the issue is on CISA's list of
  vulnerabilities attackers are actively exploiting. Treat these urgently.
- **EPSS** — a probability score that a vulnerability will be exploited soon.
- **CVE** — a public identifier for a specific known vulnerability, like
  `CVE-2026-0001`.

## Scan language

- **Discovery** — finding which hosts are up and which ports are open (Nmap).
- **Service / version detection** — identifying what software a port is running.
- **Passive checks** — observing without sending intrusive traffic. Safe by
  default.
- **Active / intrusive checks** — sending traffic that could affect a target.
  These are off by default and gated behind approval.
- **TLS review** — checking certificate and protocol configuration (testssl.sh).
- **Web assessment** — passive or limited-active analysis of a web application
  (OWASP ZAP).

## Workflow language

- **Verification** — re-scanning just one finding to confirm a fix worked. A
  verified, no-longer-observed finding is auto-resolved.
- **Risk acceptance** — formally deciding to accept a finding for a time, with an
  expiry after which it reopens.
- **Change event** — something that changed since last time: a new open port, a
  service version change, a host that appeared or disappeared.
- **Remediation unit** — a set of findings that share one exact fix boundary and
  can be assigned and tracked together.
- **Step-up authentication** — a recent password or strong-factor confirmation
  required before a sensitive action such as changing identity policy, revealing
  a one-time token, or downloading a report.
