# VulnaAgent Windows packaging

Builds the MSI that installs VulnaAgent as a Windows service.

> **Status:** the Go binary cross-compiles and is verified in CI on every commit.
> The MSI itself is built only on Windows with the WiX toolset, so nothing in this
> directory has been exercised on a non-Windows developer machine — including the
> `VulnaDashDlg` wizard page, whose control layout has never been rendered. Treat a
> first MSI build as unverified until it has installed, enrolled, reported
> inventory, and uninstalled cleanly on a real image.
>
> The wizard is a custom dialog set rather than `WixUI_Minimal`, and that is not a
> style preference. `WixUI_Minimal` ends its sequence directly from the welcome
> dialog's install button, so a page published after it never runs — the installer
> would look correct, ask nothing, and quietly install an endpoint that never
> enrols. Anything that reintroduces that shape will fail silently rather than
> loudly, so check the dialog actually appears when changing this file.

## Requirements

- Windows 10/11 or Server 2019+ (x64 or arm64)
- [WiX Toolset v4+](https://wixtoolset.org/) with `WixToolset.Util.wixext` and
  `WixToolset.UI.wixext`
- Go 1.26+
- `signtool` from the Windows SDK, plus a code-signing certificate, for a
  releasable package

## Build

```powershell
./build.ps1 -Version 0.1.0 -Architecture amd64
```

For a signed package:

```powershell
./build.ps1 -Version 0.1.0 -CertificateThumbprint <thumbprint>
```

An unsigned MSI will trip SmartScreen, and more importantly leaves an endpoint no
way to distinguish a genuine package from a substituted one. Unsigned builds are
for development only.

## Install

One package serves both paths. It installs two programs:

| | Runs as | Purpose |
|---|---|---|
| `VulnaAgent` service | LocalSystem, from boot | collects and reports |
| `vulnatray.exe` | the logged-in user, from logon | shows status in the notification area |

The tray is a separate process out of necessity: a LocalSystem service runs in
session 0, which has no desktop, so it cannot draw a tray icon at all. The
companion only reads a status file the service publishes — it holds no credential
and sends the service nothing.

### Mass deployment (unattended)

Supply the orchestrator and a token and the endpoint installs and enrols in one
step. The token is never embedded in the package, so the same MSI can be staged on
a share and reused across a fleet.

```powershell
msiexec /i VulnaAgent-0.1.0-amd64.msi /qn `
  SERVER_URL=https://vulna.example.com:8443 `
  ENROLL_TOKEN=vscout_...
```

### Double-click

Running the MSI directly asks for two things: the address of VulnaDash
(`10.1.1.143:8443` or `vulna.example.com:8443` — HTTPS is assumed) and the site code this PC
belongs to. Neither is a secret. The installer submits a request to join and
finishes; the PC then appears in VulnaDash awaiting approval.

**The installer does not wait for that approval**, and should not. Blocking a
progress bar until somebody in another room opens a browser would look like a
hang, and a machine shut down mid-decision would never learn the answer. The
service does the waiting instead, and picks it up again across reboots.

While it waits, the Vulna icon in the notification area shows a verification code:

```
Status: awaiting approval
Verification code: 7425-139A
Approve this PC in VulnaDash to finish setup.
```

Read that code to whoever administers VulnaDash. They approve the matching entry
under **Appliances → Add an endpoint → Awaiting approval**, and the agent finishes
setup on its own within a few seconds.

That code is the security of this path, not decoration. It is derived from the
public key this PC generated locally, and it is that key the issued certificate
binds. An administrator who matches it knows *which key* they are certifying.
Someone else submitting a request that names itself `FINANCE-PC-04` cannot produce
the same code, because they cannot produce the same key — which is exactly why the
hostname shown next to it is treated as a hint and never as evidence.

Open enrolment is off until a site turns it on (`allow_open_enrollment`), so this
path does not exist on a site that has not asked for it.

Enrolment can also still be driven by hand, which is the right choice when the
software is deployed separately from the decision to admit the machine:

```powershell
& "C:\Program Files\Vulna\Agent\vulnaagent.exe" request -server https://vulna.example.com:8443 -site HQ
```

Mint the token in VulnaDash as **kind: agent**, with a lifetime and reuse cap that
match the rollout — `8h` with a cap for a scheduled push, or `unlimited` and
uncapped for an open-ended one. Revoke it when the rollout finishes; that, not the
clock, is what ends an unlimited token's life.

`ENROLL_TOKEN` is optional. Omitting it installs the service without enrolling,
which is the right choice when enrollment is driven separately:

```powershell
& "C:\Program Files\Vulna\Agent\vulnaagent.exe" enroll -server https://vulna.example.com:8443
# reads the token from VULNAAGENT_ENROLL_TOKEN
```

Enrolling does **not** authorize anything. The endpoint appears in VulnaDash as
pending until an administrator approves it, and even then its signed policy permits
only local inventory of its own host.

## What gets installed

| Path | Contents |
|---|---|
| `%ProgramFiles%\Vulna\Agent\vulnaagent.exe` | the agent service |
| `%ProgramFiles%\Vulna\Agent\vulnatray.exe` | the tray companion |
| `%ProgramFiles%\Vulna\Agent\vulna.ico` | the Vulna mark, used by the tray and Add/Remove Programs |
| `%ProgramData%\Vulna\agent\` | enrollment material, cached policy, result queue, `status.json`, any pending request |
| Service `VulnaAgent` | LocalSystem, automatic start, restart-on-failure |
| `HKLM\...\CurrentVersion\Run` → `VulnaAgentTray` | starts the tray for each user at logon |

The service runs as LocalSystem because reading machine-wide installed software and
OS build state requires it. That privilege is the reason the agent launches no
child processes, ships no network scanner, and refuses any target but its own host —
see `internal/policy` for the enforcement and `docs/threat-model.md` for the
reasoning.

## Uninstall

```powershell
msiexec /x VulnaAgent-0.1.0-amd64.msi /qn
```

This stops and removes the service and the tray's autostart entry, but **leaves
`%ProgramData%\Vulna\agent` alone**. A tray already running in a user session
exits at their next logoff; nothing it holds open blocks the uninstall. Removing the software from a machine is not the same as retiring the
endpoint: deleting its identity locally would strand the probe record in VulnaDash.
Revoke the endpoint centrally first, then remove the state directory by hand if the
machine is being decommissioned.

## Group Policy / Intune

The MSI is a per-machine package, and `/qn` skips the wizard entirely, so it
deploys as-is. Pass `SERVER_URL` and `ENROLL_TOKEN` as MSI properties in the
deployment profile. A token short-circuits the approval queue — which is the point
at fleet scale, where an administrator approving several hundred machines
individually would approve them all without looking, and the queue would be worse
than useless. Because a fleet
rollout means one token redeemed many times, use a reusable agent-kind token and
revoke it once the deployment reports complete.
