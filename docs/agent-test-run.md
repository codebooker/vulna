# VulnaAgent test run on a Windows VM

A first end-to-end run of VulnaAgent against a VulnaDash instance. Every step below
was executed against a live single-host stack, except the Windows-specific ones,
which are marked.

## What has already been proven

Running the darwin build against a real stack exercised the whole chain apart from
the registry read:

- enrollment over mTLS with an agent-kind token
- the endpoint enrolling as `kind=agent` with **zero** network bindings
- the signed policy arriving as `target_mode: self`, no CIDRs, one permitted plugin
- job dispatch, poll, signed-job verification, and acceptance
- the loopback target being accepted and the job executing
- a terminal failure reported back precisely

The collector refused with *"Windows software inventory requires a Windows host
(running darwin)"*, which is the correct behavior off Windows.

Since then, `collect_windows.go` has been exercised on real Windows hardware:
software and driver collection, architecture read from the PE header, OS build
correlation, and both correct positives and correct negatives (a browser one patch
ahead produced zero findings; one patch behind produced hundreds). The interactive
enrolment path has been run end to end against a live server with the real binary.

**Still unproven: the MSI itself**, including the installer's VulnaDash-address
dialog, and the Windows *service* path — every run so far has been a console
process. Treat both as unverified.

## 1. VulnaDash

The stack must be reachable from the VM. On the host:

```bash
cp .env.example .env
```

Then set these, or the API will not start:

| Variable | Requirement |
|---|---|
| `POSTGRES_PASSWORD` | 16+ chars |
| `VULNA_SECRET_KEY` | 32+ chars |
| `VULNA_MASTER_KEY` | 32+ chars |
| `VULNA_AUDIT_INTEGRITY_KEY` | 32+ chars — **absent from `.env.example`'s populated set** |
| `VULNA_ADMIN_EMAIL` | a routable address; reserved domains like `.test` are rejected at login |
| `VULNA_ADMIN_PASSWORD` | 16+ chars |

```bash
docker compose -f docker-compose.yml -f docker-compose.single-host.yml up -d --build
```

Expect `relay-egress` to sit in `restarting` — it needs WireGuard and is unrelated
to the agent.

**The VM must reach the host on :8443**, not :443. Probes use a dedicated mTLS
listener; :443 is the browser UI and strips the client-certificate header. Use the
host's LAN IP in the agent's `-server` and allow inbound 8443.

## 2. Export the server CA

The stack defaults to `CADDY_TLS=internal`, so the server certificate is issued by
Caddy's own root. The agent verifies against it, and without this file enrollment
fails on certificate verification. This is the step most likely to cost you an
hour.

```bash
docker compose -f docker-compose.yml -f docker-compose.single-host.yml \
  exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > caddy-root.crt
```

Copy `caddy-root.crt` to the VM. Confirm it is the right file:

```bash
openssl x509 -in caddy-root.crt -noout -subject
# subject= /CN=Caddy Local Authority - <year> ECC Root
```

## 3. Mint an agent-kind token

This is the unattended path, and the one to use for a scripted test run. To
exercise the interactive path instead — where the machine asks and an
administrator approves — skip to [§4b](#4b-alternative-enrol-by-request-instead-of-by-token).

Kind is fixed by the token, never chosen by the endpoint, so this must say `agent`.

```bash
curl -sk -X POST https://localhost/api/v1/probes/enrollment-tokens \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"site_id":"<site>","probe_name":"agent","probe_kind":"agent",
       "ttl":"8h","max_enrollments":null}'
```

`max_enrollments: null` is unlimited reuse and `ttl` accepts `15m`, `8h`, or
`unlimited`. For a single VM, `"max_enrollments": 1` is enough. The secret is shown
once. Revoke it when finished:

```bash
curl -sk -X POST https://localhost/api/v1/probes/enrollment-tokens/<id>/revoke \
  -H "Authorization: Bearer $JWT"
```

## 4. Install on the VM *(Windows, unproven)*

Build the MSI on a Windows machine with WiX — see
[`scout/packaging/windows/README.md`](../scout/packaging/windows/README.md).

For a first run, prefer the bare binary over the MSI. It isolates the agent from
the packaging, so a failure has one possible cause instead of two:

```powershell
$env:VULNAAGENT_ENROLL_TOKEN = "vscout_..."
.\vulnaagent-windows-amd64.exe enroll `
  -server https://<host>:8443 `
  -server-ca C:\caddy-root.crt
.\vulnaagent-windows-amd64.exe run -server https://<host>:8443 -server-ca C:\caddy-root.crt
```

State lands in `%ProgramData%\Vulna\agent`. Run elevated: reading machine-wide
uninstall keys needs it, and the service runs as LocalSystem for the same reason.

## 4b. Alternative: enrol by request instead of by token

Exercises the path a double-click install takes. Open the site for requests first —
it is closed by default, and that default is deliberate:

```bash
curl -sk -X PATCH https://localhost/api/v1/sites/<site> \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"allow_open_enrollment": true}'
```

On the VM, with no token anywhere:

```powershell
.\vulnaagent-windows-amd64.exe request `
  -server https://<host>:8443 -site <site-code> -server-ca C:\caddy-root.crt
```

It prints a verification code and waits. `-wait=false` submits and exits instead,
which is what the MSI does; the service then finishes the wait on startup.

Approve it in **Appliances → Add an endpoint → Awaiting approval**, matching the
code on the VM's screen. Or by API:

```bash
curl -sk https://localhost/api/v1/probes/enrollment-requests \
  -H "Authorization: Bearer $JWT"
curl -sk -X POST https://localhost/api/v1/probes/enrollment-requests/<id>/approve \
  -H "Authorization: Bearer $JWT"
```

The agent finishes on its next poll. Worth checking rather than assuming, because
it is the whole security claim: the code must be the first eight hex characters of
the request's `public_key_fingerprint`, and the issued certificate's public key
must equal the agent's local `client_key.pem` public half.

```bash
openssl x509 -in client_cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | shasum -a 256
openssl pkey -in client_key.pem -pubout -outform DER | shasum -a 256
```

Both digests must match, and match the fingerprint the queue showed. A machine
enrolled this way needs no separate approval in §5 — approving the request *is* the
approval.

## 5. Approve

Token-enrolled endpoints only. An unapproved endpoint heartbeats but is never
dispatched work.

```bash
curl -sk -X POST https://localhost/api/v1/probes/<probe-id>/approve \
  -H "Authorization: Bearer $JWT"
```

Confirm what enrolled:

```bash
curl -sk https://localhost/api/v1/probes -H "Authorization: Bearer $JWT"
```

`kind` must be `agent`. If it says `scout`, the token was minted wrong — stop, the
endpoint would inherit network scope.

## 6. Dispatch inventory

```bash
curl -sk -X POST https://localhost/api/v1/jobs/agent-inventory \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"probe_id":"<probe-id>"}'
```

No target and no asset are supplied. The agent has exactly one legitimate target,
and its asset is resolved from an `agent_id` identifier — created on first dispatch,
reused after, and weighted so a later network discovery of the same machine merges
onto it rather than duplicating.

The response should carry `requested_targets_json: ["127.0.0.1/32"]`.

## 7. What success looks like

```bash
curl -sk "https://localhost/api/v1/jobs/<job-id>" -H "Authorization: Bearer $JWT"
curl -sk "https://localhost/api/v1/software?asset_id=<asset-id>" -H "Authorization: Bearer $JWT"
curl -sk "https://localhost/api/v1/findings?asset_id=<asset-id>" -H "Authorization: Bearer $JWT"
```

- job `status: completed`
- software inventory populated with `source: agent`
- the asset's `operating_system` reading like `Windows 11 Pro 23H2 10.0.22631.3737`
  — the trailing revision is the point, since a bare build cannot distinguish a
  patched host from an unpatched one
- kernel-mode drivers present alongside applications. Filter the software list on
  the driver kind; a host with zero drivers reported means the driver collector
  did not run, not that the machine has none.
- findings only if the local CVE cache has matching records. A fresh instance has
  not synced NVD, so **zero findings is expected and is not a failure.** Judge
  correlation by seeding a CVE or after a feed sync, not on first run.

Inventory also dispatches on its own, fleet-wide, without anything in §6. A quiet
agent that reports on schedule is working; §6 only forces it to happen now.

### The tray *(Windows, unproven)*

Installed by the MSI, and not present when running the bare binary. It reads the
status file the service publishes and shows connection state, version, and — while
an endpoint is waiting — its verification code. It is the only place that code is
legible after a silent install, so if it is blank during §4b, treat that as a
defect rather than cosmetic.

## Verify the scope limit holds

The security claim is worth testing directly rather than trusting:

```bash
# Must be refused: an agent cannot be given a network scan.
curl -sk -X POST https://localhost/api/v1/jobs \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"probe_id":"<probe-id>","targets":["10.0.0.0/24"]}'
```

Expect 422 and "cannot run network assessments". Also confirm the endpoint holds no
network binding:

```sql
select kind, (select count(*) from network_scouts ns where ns.probe_id = p.id)
from probes p where p.id = '<probe-id>';
```

`agent | 0`.

## Things that will look like bugs and are not

| Symptom | Explanation |
|---|---|
| `relay-egress` restarting | needs WireGuard; unrelated |
| Zero findings | NVD not synced on a fresh instance |
| Agent heartbeats before approval | intended; only revoked/disabled are refused |
| No KB/hotfix list | not implemented — the OS build revision is what is reported |
| Stuck on "awaiting approval" | nobody has approved it; check the queue in VulnaDash |
| Request rejected with "not accepting enrolment requests" | the site has not set `allow_open_enrollment`, or the site code is wrong — both answer identically on purpose |
| No tray icon | the tray is a per-user process started at logon and is installed only by the MSI |
| Per-user software missing | that user's registry hive was not loaded when collection ran |
| Frontend tests fail locally | Node 26 incompatibility, not a repo defect — see below |

### Running the frontend suite on Node 26

Node 26 ships a built-in `localStorage` that throws unless a backing file is given,
which fails every test touching auth state. Supplying one is not enough on its own:
a single file is shared across parallel workers, so tests overwrite each other's
token and fail in a different combination each run. Both flags are needed.

```bash
NODE_OPTIONS="--localstorage-file=$(mktemp)" npx vitest run --no-file-parallelism
```

With both, the suite is green. On Node 22/24 neither is needed.
