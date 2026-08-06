# ADR 0046: A self-scoped Windows agent, and enrollment that does not require a token

## Status

Accepted for Phase 45. Amends [ADR 0003](0003-probe-enrollment-and-mtls.md),
whose "single-use, 15-minute token" is no longer the only enrollment path.

## Context

Network assessment cannot see a host that does not answer. A Windows PC with its
host firewall closed reports clean to a Scout sweeping its subnet while running a
vulnerable browser, an unpatched driver, and a missing cumulative update. The
machines most likely to be affected — laptops — are also the ones least likely to
be on a network anyone scans.

Collecting that from inside the host means running code on the endpoint with
enough privilege to read machine-wide installation state. That is a meaningfully
larger grant than a Scout's, and it is granted on many more machines, so the
question is not whether the agent behaves but what it is capable of at all.

Enrollment is the second problem. A token proves an administrator authorized a
specific install before it happened, which is exactly what an unattended fleet
push needs. It is also impossible to supply when a person double-clicks an
installer, and prompting for one would put an enrollment secret into a dialog
whose properties are written to an installer log.

## Decisions

### 1. The agent is a distinct endpoint kind, enforced rather than configured

`agent` joins `scout` and `relay` as a probe kind. Its signed policy carries
`target_mode: "self"` and zero CIDRs. A policy naming a CIDR, or requesting public
addresses, is refused at load; the only acceptable target is the endpoint's own
loopback.

The kind is fixed by the token an administrator minted, or by the server for
interactive enrollment, and is never chosen by the endpoint. VulnaDash also
refuses to create a network scan job for an agent-kind endpoint, so the
restriction does not depend on the endpoint enforcing it.

### 2. Privilege is bounded by capability, not by policy

The service runs as LocalSystem because reading machine-wide uninstall keys and OS
build state requires it. It therefore launches no child processes, ships no
scanner, and executes nothing a job tells it to execute. The agent has no
mechanism through which a compromised orchestrator could run code on an endpoint.

### 3. The tray is a separate, read-only process

A LocalSystem service runs in session 0 and cannot draw a tray icon. The
companion runs as the logged-in user and only reads a status file the service
publishes. It holds no credential and has no channel back to the service, so a
standard user has nothing to send that a privileged process would act on.

### 4. Enrollment tokens may be reusable and non-expiring

A fleet rollout redeems one token many times. Tokens now carry a lifetime of
`15m`, `8h`, or `unlimited`, and a reuse cap that may itself be unlimited, and
they can be revoked before either bound is reached. For an unlimited token,
revocation is the bound.

This supersedes the "single-use, 15-minute" property in ADR 0003. That property
was a mitigation for token theft; the mitigation is now a bounded reuse cap plus
revocation, and the operator chooses where on that trade-off a given rollout sits.

### 5. Interactive enrollment binds approval to a key, not to a name

A machine with no token may submit a request carrying only its own CSR. Nothing
is issued: no certificate, key, or policy exists until an administrator approves,
which is what makes accepting the submission from an unauthenticated caller
reasonable.

The verification code shown to the operator and to the administrator is derived
from the public key inside that CSR — the same key the issued certificate binds.
Matching the code therefore establishes that the request came from the machine in
front of you, which a self-reported hostname can never establish. An impostor may
claim any name; it cannot present another machine's key, and so cannot show that
machine's code.

Supporting constraints:

- Off per site until `allow_open_enrollment` is set. Opening an unauthenticated
  queue is always deliberate.
- A wrong site code and a closed site are answered identically, so an
  unauthenticated caller cannot enumerate sites.
- Pending requests are capped per site. A queue anyone can flood is a queue an
  administrator stops reading, and that is how a genuinely rogue request gets
  waved through.
- Requests expire on read rather than waiting for a sweep, so a lapsed request
  stops being approvable immediately.
- Approving requires `scouts.manage` plus step-up. Denying discards the CSR.

### 6. The installer asks; the service waits

The installer submits the request and exits. Blocking an install on a person in
another room clicking Approve reads as a hang, and a machine powered off during
the decision would never collect its answer. The service resumes the wait at
startup, across reboots.

The key is written to disk before the request is sent, so a restart resumes the
same request rather than generating a new key — which would change the code on
screen and leave an unmatched entry in the queue.

A transport failure is not a decision. Only an explicit denial, an expiry, or an
orchestrator with no record of the request ends the wait.

## Consequences

Vulnerability data now exists for hosts that network assessment structurally
cannot see, and it arrives without stored credentials — unlike the WinRM
collector, which needs one.

The cost is a second enrollment path to reason about, and an unauthenticated
endpoint on the appliance. That endpoint is defensible only because it issues
nothing, and only while the caps and the per-site opt-in remain in place; both are
load-bearing rather than incidental.

An agent's findings describe what is installed, not what is exposed. It
complements network assessment and does not replace it, and a deployment that
treats agent coverage as scan coverage will be wrong about its own exposure.
