# Vulna Threat Model

> **Status:** Current pre-1.0 threat model. It uses a STRIDE-oriented approach
> and is reviewed as part of release qualification.

## Assets to protect

- Integrity and authenticity of job envelopes and local policies.
- Confidentiality of evidence, credentials, and scan results.
- The certificate authority and job-signing keys.
- Cross-tenant / cross-organization data isolation.
- The safety of assessed environments (no unauthorized or destructive actions).
- Availability and integrity of the audit trail.

## Trust boundaries

1. Browser ↔ VulnaDash (HTTPS).
2. VulnaScout ↔ VulnaDash (outbound HTTPS + mutual TLS).
3. Reverse proxy ↔ API. The proxy terminates probe mTLS and forwards the
   verified client-certificate fingerprint in `X-Vulna-Client-Cert-Fingerprint`.
   **The API must never be published directly**: it trusts that header, and the
   proxy strips any client-supplied value. Exposing the API port directly would
   permit fingerprint-header spoofing (see ADR 0003).
4. VulnaDash ↔ PostgreSQL / Redis (internal network).
5. VulnaScout ↔ scanner child processes (sandboxed, resource-limited).
6. VulnaScout ↔ assessed targets (policy-enforced scope).
7. Browser / VulnaDash ↔ operator-configured OIDC or SAML identity provider.
8. Directory provisioning client ↔ `/scim/v2` (organization bearer token).
9. Personal/service automation client ↔ `/api/v1` (expiring API token).
10. VulnaScout authenticated collector ↔ one assessed host (ephemeral in-memory
    credential, pinned host identity, fixed read-only command allowlist).
11. VulnaDash worker ↔ operator-configured ticket provider (selected finding
    fields, purpose-bound secret, outbound HTTPS).
12. Central Relay egress ↔ VulnaRelay ↔ approved site LAN (WireGuard, central
    allow/deny policy, and Relay forwarding rules).
13. VulnaAgent ↔ VulnaDash (outbound HTTPS + mutual TLS). Unlike a Scout, an
    agent's signed policy carries `target_mode: "self"` and **zero CIDRs**: its
    only permitted target is its own loopback, and the orchestrator additionally
    refuses to create a network scan job for an agent-kind endpoint.
14. VulnaAgent service (LocalSystem) ↔ the Windows registry and driver state it
    reads. The privilege is required to read machine-wide installation state,
    which is why the agent launches no child processes, ships no scanner, and
    executes nothing a job names.
15. VulnaAgent service (session 0) ↔ tray companion (the logged-in user's
    session). One-way: the companion only reads a status file the service
    publishes. It holds no credential and has no channel back, so a standard user
    has nothing to send that a privileged process would act on.
16. Unenrolled machine ↔ VulnaDash enrollment-request endpoint (unauthenticated,
    per-site opt-in). Nothing is issued before an administrator approves; the
    request carries only the machine's own CSR.

## Threats and controls (STRIDE summary)

| Threat | Example | Primary controls |
|---|---|---|
| **Spoofing** | Forged probe or forged server | Mutual TLS, enrollment tokens, bounded client certs, revocation checks |
| **Tampering** | Altered job envelope or result | Ed25519-signed jobs/policies, content hashes on result chunks, strict parsers |
| **Repudiation** | Denying who approved a pentest | Append-only audit log with actor, source IP, request ID |
| **Information disclosure** | Evidence or credential theft | Encryption at rest, RBAC, signed expiring download URLs, no secrets in logs/reports |
| **Denial of service** | Oversized uploads, decompression bombs | Size/rate limits, resource controls, timeouts |
| **Elevation of privilege** | Command injection via plugin config | Typed inputs, allowlisted flags, no arbitrary shell, least-privilege sandboxing |

## Specific threats to address (from build plan §29)

- Compromised orchestrator sends malicious jobs → probe local-policy enforcement
  and job signing bound the blast radius.
- Compromised probe uploads forged results → per-probe certificate, server-side
  validation, and correlation reduce trust in a single probe.
- Enrollment-token theft → tokens are stored only as hashes and never
  retrievable after minting. A fleet rollout redeems one token many times, so
  single use is no longer the control: a token carries a lifetime (`15m`, `8h`,
  or `unlimited`) and a reuse cap, and can be revoked before either bound. An
  unlimited token is bounded by revocation, not by the clock, and leaving one
  live after a rollout completes is the operator error this control depends on
  avoiding.
- Forged enrollment *request* on the token-less path → nothing is issued before an
  administrator approves, so a forged request is inert. What the administrator
  approves is a key, not a name: the verification code is derived from the public
  key inside the submitted CSR, and the issued certificate binds that same key. An
  impostor claiming a legitimate machine's hostname cannot present its key and so
  cannot show its code.
- Approval-queue flooding → an unauthenticated queue anyone can fill is one an
  administrator stops reading, which is how a genuinely rogue request gets waved
  through. Pending requests are capped per site, expire on read, and the endpoint
  is off entirely until a site sets `allow_open_enrollment`. A wrong site code and
  a closed site are answered identically, so sites cannot be enumerated.
- Substituted or unsigned agent package → the MSI must be Authenticode-signed for
  release; an unsigned package leaves an endpoint no way to distinguish a genuine
  installer from a replaced one. Unsigned builds are development-only.
- Tampering with the agent status file to mislead an operator → the file carries
  no secret and no authority. It is display state for the tray; nothing
  privileged reads it, and no decision depends on it.
- Probe private-key theft → keys never leave the probe; revocation on heartbeat.
- Cross-tenant data leakage → organization ownership enforced in the schema and
  authorization layer; IDOR tests required.
- Malicious scanner output attacks parser → treat output as untrusted; strict,
  size-bounded parsing; sanitize before rendering.
- DNS rebinding / redirect scope escape → re-resolve DNS and re-check scope at
  execution time; restrict redirects.
- Malicious update package → signed release manifests, checksums, rollback.
- CVE feed poisoning → validate feed sources and record provenance.
- Duplicate or attacker-selected background execution → code-defined task handlers,
  unique idempotency keys, correlated database leases, bounded retries, scheduler
  advisory locking, permissioned operations APIs, and non-secret payloads.
- Worker crash during an external side effect → expiring/renewed leases, idempotent
  connector contracts, durable retry/dead-letter inspection, and audited manual retry.
- Identity-provider SSRF or DNS rebinding → HTTPS-only discovery/token/JWKS
  endpoints, address-class validation, and connection IP pinning; private IdPs
  require an explicit exception that never permits loopback/link-local/metadata.
- OIDC callback forgery or token substitution → random hashed state, encrypted
  nonce/PKCE verifier, single-use expiry, signed ID-token verification, and exact
  issuer/audience/nonce/request binding.
- SAML wrapping/replay or unsolicited assertion → OneLogin+xmlsec strict mode,
  signed assertions, `InResponseTo`, audience/destination/time validation, safe XML
  metadata parsing, and durable hashed message/assertion replay records.
- SSO lockout → enforcement requires a validated, same-administrator-tested,
  enabled provider and preserves an active local strong-MFA break-glass
  administrator; every break-glass use is audited and alerted.
- SCIM token theft or tenant confusion → high-entropy one-time values, hashes at
  rest, expiry/rotation/revocation, database rate limiting, token-derived
  organization ownership, generic cross-tenant 404s, and no local/JIT enumeration.
- Provisioning privilege escalation → SCIM cannot set roles/sites directly; only an
  administrator can preview and confirm exact group mappings. Every referenced user
  and site is rechecked against the token organization, and effective-access changes
  revoke sessions immediately.
- SCIM filter/PATCH abuse → bounded input, non-executable parser AST, allowlisted
  attributes/operators/paths, page caps, no nested groups, and sanitized logs.
- Scoped-grant confusion or horizontal privilege escalation → code-defined
  permissions, organization-owned roles/principals/scopes, and correlated query
  predicates requiring the permission and site to originate from the same grant.
- API-token theft → high-entropy one-time values, hashes at rest, mandatory expiry,
  optional IP CIDRs, immediate rotation/revocation, principal authorization-version
  binding, generic authentication failure, and no interactive step-up capability.
- Service-account impersonation or attribution loss → no password/SSO/SCIM login,
  explicit service-principal audit actor type, organization isolation, and nullable
  legacy user foreign keys rather than forged user attribution.
- Vault credential disclosure or cross-Scout replay → distinct SSH/WinRM encryption
  purposes, no read API, deterministic organization/site-bound resolution, explicit
  per-Scout opt-in, X25519/HKDF/ChaCha20-Poly1305 job envelopes with authenticated
  job/Scout/expiry binding, and decrypt-after-signature/policy/scope validation.
- Authenticated collector command injection or credential residue → exactly one
  asset-bound IP, fixed SSH/PowerShell commands, verified host keys/TLS, bounded
  time/output, memory-only secret handling, clearing after collection, strict
  normalized result parsing, and no secret-bearing output/evidence/logging.
- Ticket outage or duplicate external side effect → findings commit before an
  allowlisted worker task, provider operations use stable idempotency keys, and
  sync failures/history are persisted separately without rolling back findings.
- Ticket credential or evidence disclosure → a dedicated encryption purpose,
  one-way APIs, step-up management, tested-before-enable configuration, selected
  outbound fields, and explicit exclusion of evidence/raw scanner output from task
  payloads, audit metadata, and portability exports.
- Premature ticket closure or deadline tampering → immutable SLA calculations
  and exception history, risk-acceptance pause only by explicit policy, and normal
  closure only after a successful verification (or an explicit audited override).
- Compromised or misrouted Relay → the endpoint receives no scanner credentials or
  job-signing keys; central egress and endpoint forwarding both apply approved and
  denied IPv4 ranges; overlapping peer routes are rejected; tunnel health, the
  per-Relay kill switch, the organization switch, and certificate revocation all
  fail closed.
- Relay scope bypass through another Scout → Relay-managed ranges are included only
  in the configured central Scout's signed policy, that Scout is forced primary for
  the Relay-backed network, and job validation intersects explicit network targets
  with the selected Scout's policy.

## Required controls (baseline)

mTLS · signed jobs · signed local policy · signed plugin releases · checksums ·
strict parsers · content sanitization · least privilege · encrypted evidence ·
RBAC · append-only audit trail · SBOMs · dependency scanning · reproducible
releases where feasible.

## Privacy and data ownership

Vulna is self-hosted and does not require an account, license server, hosted
control plane, or telemetry endpoint, and the running application never contacts a
release server. The only outbound traffic is intelligence-feed downloads and the
SMTP/webhook notifications an operator configures; every destination is listed on
the privacy page. Telemetry is off by default, opt-in only, and strictly
anonymous (aggregate counts, no PII or cross-installation identifier). Data
portability is bounded by these controls:

- **Export excludes secrets** — the data export carries only non-secret categories
  (see the [data map](data-map.md)); keys, credentials, evidence, and raw output
  never appear.
- **Untrusted import** — a bundle is validated (schema, checksum, ownership) and
  never applied automatically; a bundle from another organization is refused, so
  portability cannot become a cross-organization authorization bypass. Trust roots,
  privileged users, and signing keys are never overwritten by an import; a host
  move is a backup/restore that deliberately preserves CA and Scout identity.

## Out of scope (current)

- Vulnerabilities in third-party scanner tools themselves.
- Physical attacks on the orchestrator host beyond disk-encryption guidance.
- Nation-state supply-chain compromise of the base OS/toolchain.
