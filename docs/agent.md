# VulnaAgent (Windows endpoints)

VulnaAgent is a **self-scoped endpoint agent** for Windows. It inventories the
software, drivers, and operating-system build of the single machine it is
installed on, sends that inventory to VulnaDash, and VulnaDash correlates it
against known CVEs.

> **Pre-release.** The agent and its collectors have been exercised end to end on
> real Windows hardware, but the MSI itself has never been built — that requires
> Windows and the WiX toolset. Treat a first packaged deployment as unverified.
> See the [support matrix](support-matrix.md).

## Why an agent at all

A network scan can only see what the network can reach. A Windows PC with its
host firewall closed answers nothing, so a Scout sweeping that subnet reports a
clean host — while a vulnerable Chrome, an unpatched driver, and a missing
cumulative update sit on it undetected.

That is the gap the agent fills, and it is a different gap from the one a remote
Scout or a Relay fills. Those exist because the appliance cannot *reach* a
network. An agent exists because some things are only visible from inside the
host, whether or not the appliance can reach it. A roaming laptop is the clearest
case: it is rarely on a network you scan, and it is the machine most likely to be
running something old.

An agent complements network assessment rather than replacing it. It knows what
is installed; it does not know what is exposed.

## What it collects

| | Source |
|---|---|
| Installed software | machine-wide uninstall keys, in both the 64-bit and 32-bit registry views, plus per-user installs enumerated across loaded user hives |
| Kernel-mode drivers | service registry entries of kernel/filesystem driver type, with versions read from the binary's version resource |
| Operating system | product name, version, and the full four-component build including the update revision |
| Architecture | read from each binary's PE header, not inferred from the registry view it was found in |

Per-user enumeration matters more than it sounds. Chrome installs per user by
default, and the service runs as LocalSystem — so reading the current user's
registry would read SYSTEM's own profile and find nothing.

The agent collects inventory. It runs no scanner, sends no traffic to any other
host, and executes nothing it is told to execute.

## What it is allowed to do

An agent is a distinct **endpoint kind**, not a Scout with different settings,
and the difference is enforced rather than documented:

- Its signed policy carries `target_mode: "self"` and **zero CIDRs**. A policy
  that names a CIDR, or asks for public addresses, is refused at load.
- The only address it will accept as a target is its own loopback.
- VulnaDash refuses to create a network scan job for an agent-kind endpoint at
  all, so the refusal does not depend on the endpoint being well-behaved.
- Its kind is fixed by the enrollment token an administrator minted, or by the
  server for interactive enrollment. An endpoint never chooses what it becomes.
- It launches no child processes and ships no scanner binary.

The service runs as LocalSystem because reading machine-wide uninstall keys and
OS build state requires it. That privilege is precisely why the rest of the list
is as short as it is: the more an agent could be told to do, the more that
privilege would be worth stealing.

## The two processes

| | Runs as | Purpose |
|---|---|---|
| `VulnaAgent` service | LocalSystem, from boot | collects and reports |
| `vulnatray.exe` | the logged-in user, from logon | shows status in the notification area |

The tray is a separate process out of necessity, not preference: a LocalSystem
service runs in session 0, which has no desktop, so it cannot draw a tray icon at
all. The companion only reads a status file the service publishes. It holds no
credential and sends the service nothing — there is nothing for a standard user
to send, and so nothing for a privileged process to act on.

The tray shows whether the last heartbeat reached VulnaDash, the running version
and commit, and — while an endpoint is waiting to be admitted — its verification
code.

## Enrolling an endpoint

Two paths, for two genuinely different situations. Both end with an endpoint that
is pending until an administrator approves it, and whose approved scope is only
its own host.

### Unattended, for a fleet

An administrator authorizes the install in advance by minting an **agent-kind**
token, and the deployment carries it:

```powershell
msiexec /i VulnaAgent-0.1.0-amd64.msi /qn `
  SERVER_URL=https://vulna.example.com:8443 `
  ENROLL_TOKEN=vscout_...
```

`/qn` skips the wizard entirely, so this is unchanged by anything below. Match
the token's lifetime and reuse cap to the rollout — `8h` with a cap for a
scheduled push, `unlimited` and uncapped for an open-ended one — and revoke it
when the rollout finishes. For an unlimited token, revocation is what ends its
life; the clock does not.

A token deliberately bypasses the approval queue. That is the point at fleet
scale: an administrator asked to approve four hundred machines individually would
approve them all without looking, which is worse than not asking.

### Interactive, for a single machine

Nobody is standing by to supply a token when a person double-clicks an installer,
and prompting for one would mean pasting a secret into a dialog that writes its
properties to a log. So the machine asks instead.

1. The installer asks for the **VulnaDash address** and a **site code**. Neither
   is a secret. A bare address is fine — `10.1.1.143:8443` becomes
   `https://10.1.1.143:8443`. Only HTTPS is ever assumed; plaintext has to be
   typed out, because guessing it would put an enrollment request on the wire in
   the clear. Include the port: endpoints reach the mutual-TLS listener on
   **8443**, not 443.
2. The installer submits the request and **finishes**. It does not wait. A
   progress bar blocked on somebody in another room clicking Approve reads as a
   hang, and a machine shut down mid-decision would never learn the answer.
3. The service completes the wait in the background, across reboots if it has to.
   Meanwhile the tray shows:

   ```
   Status: awaiting approval
   Verification code: 96BC-4F3E
   Approve this PC in VulnaDash to finish setup.
   ```

4. An administrator opens **Appliances → Add an endpoint → Awaiting approval**,
   finds the entry showing that same code, and approves it.
5. The agent collects its certificate on its next poll and starts reporting.

The same flow is available without the MSI:

```powershell
& "C:\Program Files\Vulna\Agent\vulnaagent.exe" request -server https://vulna.example.com:8443 -site HQ
```

**Interactive enrollment is off until you turn it on.** A site accepts requests
only once `allow_open_enrollment` is set on it, so opening an unauthenticated
queue is always a deliberate act. Pending requests are capped per site and expire
if nobody decides them.

### Why the code is the thing that matters

The verification code is not a formality, and it is not a password. It is derived
from the public key inside the certificate-signing request the machine generated
locally and never sent anywhere else. The certificate an approval issues binds
that same key.

So matching the code on the screen in front of you against the code in VulnaDash
answers exactly one question — *is this the machine I am looking at?* — and it
answers it in the only way that holds up. Someone else submitting a request that
names itself `FINANCE-PC-04` cannot show the same code, because they cannot
present that machine's key.

This is why the queue shows a self-reported hostname in small grey text and the
code in large type. The hostname helps you recognise a machine. It is not
evidence, and nothing in the flow treats it as any.

Approving requires the `scouts.manage` permission and step-up authentication.
Denying discards the key material and issues nothing.

## Reporting

VulnaDash asks each enrolled agent for inventory on a fleet-wide cadence, and
inventory can also be dispatched on demand. Correlation runs server-side when the
result arrives.

Two things about correlation are worth knowing, because both were wrong once and
the failure mode was silent:

- **Vendor comes from the CVE data, never from the publisher string.** A vendor
  parsed out of "Igor Pavlov" does not match the CPE vendor `7-zip`, and using it
  as a filter silently produced zero findings for correctly-inventoried software.
  The publisher can confirm a vendor the CVE data already names; it cannot assert
  one.
- **A removed package resolves its findings.** Inventory is a census, not a
  stream of events, so anything not seen in the current report is treated as gone
  rather than left open forever.

Operating-system findings require a full four-component build. A three-component
build satisfies every version range in every Windows CVE, which would flood a
host with findings that mean nothing.

## What gets installed

| Path | Contents |
|---|---|
| `%ProgramFiles%\Vulna\Agent\` | `vulnaagent.exe`, `vulnatray.exe`, `vulna.ico` |
| `%ProgramData%\Vulna\agent\` | enrollment material, cached policy, result queue, `status.json`, any pending request |
| Service `VulnaAgent` | LocalSystem, automatic start, restart on failure |
| `HKLM\...\CurrentVersion\Run` → `VulnaAgentTray` | starts the tray for each user at logon |

Uninstalling stops and removes the service and the tray's autostart entry but
**leaves `%ProgramData%\Vulna\agent` alone**. Removing software from a machine is
not the same as retiring the endpoint: deleting its identity locally would strand
the probe record in VulnaDash. Revoke the endpoint centrally first, then remove
the directory by hand if the machine is being decommissioned.

## Networking

Outbound only, like every other endpoint. The agent opens no listening port, and
nothing needs to reach it.

It connects to the appliance's **mutual-TLS listener on port 8443** — not 443.
Pointing an endpoint at 443 is the most common setup mistake, and it fails in a
way that looks like a certificate problem rather than a port problem.

If the appliance uses an internally-issued certificate, the endpoint needs that
CA (`-server-ca`, or `SERVER_CA` as an MSI property). Rotating the appliance's
application TLS certificate never invalidates an enrolled endpoint's identity;
those are separate certificates for separate purposes.

## Commands

```
vulnaagent enroll   -server <url> [-token-file <path>]   # token-based
vulnaagent request  -server <url> -site <code>           # ask, then wait
vulnaagent run      -server <url>                        # run in the foreground
vulnaagent status                                        # what the tray shows
vulnaagent install-service / uninstall-service
vulnaagent version
```

`request` accepts `-wait=false` to submit without waiting — what the installer
uses — and `-poll-interval` to change how often it checks.

Building from source, from a Linux or macOS workstation:

```
make agent-build-all      # vulnaagent for windows/amd64 and windows/arm64
make tray-build-all       # vulnatray for both
make agent-verify-windows # compile-check every package for windows/amd64
```

The MSI is built only on Windows — see
[`scout/packaging/windows/README.md`](../scout/packaging/windows/README.md).

## Related

- [Support matrix](support-matrix.md) — platforms, and what is pre-release
- [Threat model](threat-model.md) — trust boundaries, including the agent's
- [Deploying endpoints](deployment.md) — choosing between Scout, Relay, and agent
- [Agent test run](agent-test-run.md) — the end-to-end QA runbook
- [Troubleshooting](troubleshooting.md) — when an endpoint never appears
