# Troubleshooting

Start from a **symptom** you can observe, not from an internal component name.
Each entry lists what to check, in order. For a full component picture, open
**System Health** (Vulna Doctor) or run `vulna doctor` on the host — see
[diagnostics](diagnostics.md).

## I can't reach the dashboard

1. Is the stack running? On the host, check the containers are up.
2. Are you using the right URL and port? A `.dev` domain requires HTTPS.
3. If you put Vulna behind a reverse proxy, is TLS terminating correctly? See
   [networking](networking.md).
4. Check System Health → application/database.

## A Scout shows offline

1. On the Scout host, run `vulnascout doctor` — it tests connectivity step by step
   and gives a remediation for each failure.
2. Confirm the Scout can reach the dashboard URL and that its certificate has not
   expired (System Health → certificates).
3. Check the Scout's local emergency stop is not set (`vulnascout resume`).

## A Windows agent shows offline or never appears

A VulnaAgent endpoint is two programs: the `VulnaAgent` service, which runs as
LocalSystem from boot, and `vulnatray.exe`, which runs as the logged-in user from
logon. Most symptoms belong to one of them, not both. See [agent](agent.md) for
the component and
[`scout/packaging/windows/README.md`](../scout/packaging/windows/README.md) for
the package.

1. **It sits at "awaiting approval".** That is the normal state of an
   interactively enrolled PC, and it ends when a person decides — nothing on the
   machine will change it. In VulnaDash open **Appliances → Add an endpoint →
   Awaiting approval**, match the verification code the PC is showing, and
   approve. If the queue is empty and the PC never appeared, either the request
   expired (60 minutes by default), the site had already hit its pending cap (50
   by default), or the site does not have `allow_open_enrollment` set. A site
   that is not accepting requests answers exactly like a wrong site code, on
   purpose, so the installer cannot tell you which it was.
2. **There is no verification code to read.** The service publishes it; the tray
   only displays it. Read it directly on the machine with
   `vulnaagent status`, or from
   `%ProgramData%\Vulna\agent\status.json`. An empty `verification_code` there
   means no request is outstanding — the machine never submitted one, or it was
   already approved, denied, or expired.
3. **No tray icon.** The tray is started per user at logon from
   `HKLM\...\CurrentVersion\Run`, so it is missing until the user logs off and
   on again after installation, and it never appears in a session that is not
   interactive. Its absence says nothing about the service: check the service
   itself in `services.msc` and its entries in the Windows event log under
   source `VulnaAgent`.
4. **The MSI failed to install.** Re-run it with a log —
   `msiexec /i VulnaAgent-<version>-<arch>.msi /l*v install.log` — and read the
   log from the bottom. The package is 64-bit and per-machine, so a 32-bit
   Windows target or a non-elevated install is refused outright. An unreachable
   VulnaDash is *not* an install failure: the enrollment step is allowed to fail
   and the service retries, so the software installs and the endpoint stays
   unenrolled.
5. **Nothing collected, or the inventory looks impossibly short.** Reading the
   machine-wide uninstall keys and the OS build state needs full privilege. The
   service has it because it runs as LocalSystem; a bare `vulnaagent.exe` run
   from an ordinary console does not. Run it elevated, or run the service.
6. **Software a user installed is missing.** Per-user installs live in that
   user's registry hive, and Windows only exposes a hive under `HKEY_USERS`
   while it is loaded — which in practice means the user is logged on. A profile
   nobody has signed into since boot contributes nothing, and the next
   collection after they log on picks it up. This is a limit of what the machine
   can be asked, not a collection failure.

## A scan never finishes / is stuck

1. Maintenance → look for **stuck jobs** (running much longer than expected).
2. Check the target is actually reachable from the Scout and the scope is
   approved.
3. Cancel the stuck job and re-run with a lighter preset. On small hardware, see
   [low-resource](low-resource.md).

## A scan failed

1. Open the failed job and read its error. Subscribe a
   [notification](notifications.md) to *scan failed* to catch these early.
2. Confirm the required scanner is installed on the Scout (preset preview shows
   what will be skipped and why).

## No CVE / KEV enrichment

1. Maintenance / System Health → **feeds**. Feeds may be stale or blocked
   outbound.
2. Retry the feed sync from the Feeds panel, or import a signed
   [offline bundle](low-resource.md) on an air-gapped site.

## Low disk / storage warnings

1. Maintenance → **storage** shows usage by category.
2. Preview and run a safe [retention cleanup](maintenance.md); it never deletes
   data still referenced by reports, active findings, or legal holds.

## Something else

- System Health → generate a **redacted support bundle** to share for help; it is
  built from an allowlist and contains no secrets.
- Check [diagnostics](diagnostics.md) and, before exposing Vulna publicly, the
  [exposure checklist](administration/exposure-checklist.md).
