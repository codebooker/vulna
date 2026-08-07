// Package hostagent runs VulnaAgent: a self-scoped endpoint that inventories the
// single host it is installed on.
//
// It is a sibling of the Scout rather than a mode of it, the same way VulnaRelay
// is. Where Relay reimplemented its own transport because it has no signed policy
// at all, an agent wants the opposite: it reuses internal/agent wholesale, so it
// inherits mutual-TLS identity, Ed25519 job and policy verification, job leasing,
// the durable result queue, and terminal-status reporting. Those are the parts
// that must not be rewritten.
//
// What it deliberately does not use: the network scanner adapters, endpoint
// discovery, and the Landlock scanner sandbox. An agent launches no scanners and
// no child processes — it reads local state in-process — so there is nothing to
// isolate and no reason to carry the machinery.
package hostagent

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/codebooker/vulna/scout/internal/agent"
	"github.com/codebooker/vulna/scout/internal/api"
	"github.com/codebooker/vulna/scout/internal/buildinfo"
	"github.com/codebooker/vulna/scout/internal/config"
	"github.com/codebooker/vulna/scout/internal/enrollment"
	"github.com/codebooker/vulna/scout/internal/executor"
	"github.com/codebooker/vulna/scout/internal/policy"
	"github.com/codebooker/vulna/scout/internal/queue"
	"github.com/codebooker/vulna/scout/internal/scanners"
	"github.com/codebooker/vulna/scout/internal/scanners/windows_inventory"
	"github.com/codebooker/vulna/scout/internal/storage"
)

// The capability an agent advertises. It must match the plugin name in the signed
// policy allowlist and in the job workflow, so it is a wire contract.
const inventoryCapability = "windows_inventory"

// Ceiling on the finalize backoff, matching the Scout's.
const maxFinalizeRetryDelay = 30 * time.Second

// Execute runs the agent CLI. The signature mirrors the Scout and Relay entry
// points so the three binaries behave the same way from a service manager.
func Execute(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "vulnaagent %s\n", buildinfo.String())
		return 0
	case "enroll":
		return runEnroll(args[1:], stdout, stderr)
	case "request":
		return runRequest(args[1:], stdout, stderr)
	case "run":
		return runRun(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "install-service":
		return runInstallService(stdout, stderr)
	case "uninstall-service":
		return runUninstallService(stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "vulnaagent: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(
		w,
		"usage: vulnaagent "+
			"<enroll|request|run|status|install-service|uninstall-service|version> [flags]",
	)
}

// runInstallService registers the service. It is invoked by the installer, which
// is why it takes no flags: the path it registers must be the binary actually
// running, not one an operator retyped.
func runInstallService(stdout, stderr io.Writer) int {
	if !serviceSupported() {
		fmt.Fprintln(stderr, "vulnaagent: services are only supported on Windows")
		return 1
	}
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: cannot determine own path: %v\n", err)
		return 1
	}
	if err := InstallService(executable, stdout); err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	return 0
}

func runUninstallService(stdout, stderr io.Writer) int {
	if !serviceSupported() {
		fmt.Fprintln(stderr, "vulnaagent: services are only supported on Windows")
		return 1
	}
	if err := UninstallService(stdout); err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	return 0
}

// DefaultStateDir is where enrollment material and cached policy live.
//
// Windows has no /var, and an agent's state must not sit in a user profile that
// roams or is deleted with the account, so it goes under ProgramData.
func DefaultStateDir() string {
	if runtime.GOOS != "windows" {
		return config.DefaultStateDir
	}
	if programData := os.Getenv("ProgramData"); programData != "" {
		return filepath.Join(programData, "Vulna", "agent")
	}
	return `C:\ProgramData\Vulna\agent`
}

func loadConfig(server, stateDir, serverCA string) config.Config {
	cfg := config.Default()
	cfg.StateDir = DefaultStateDir()
	if value := os.Getenv("VULNAAGENT_SERVER_URL"); value != "" {
		cfg.ServerURL = value
	}
	if value := os.Getenv("VULNAAGENT_STATE_DIR"); value != "" {
		cfg.StateDir = value
	}
	if value := os.Getenv("VULNAAGENT_SERVER_CA"); value != "" {
		cfg.ServerCAPath = value
	}
	if server != "" {
		cfg.ServerURL = server
	}
	if stateDir != "" {
		cfg.StateDir = stateDir
	}
	if serverCA != "" {
		cfg.ServerCAPath = serverCA
	}
	cfg.ServerURL = NormalizeServerURL(cfg.ServerURL)
	return cfg
}

// NormalizeServerURL turns what a person types into a URL.
//
// The installer dialog asks for the address of VulnaDash, and what someone types
// there is "10.1.1.143" or "vulna.example.com" — not a URL with a scheme. Failing
// on that would be pedantry: the address is unambiguous, and only the punctuation
// is missing.
//
// The assumed scheme is https and nothing else. Guessing http would silently send
// an enrolment request in the clear, so an endpoint that wants plaintext has to
// say so by typing it.
func NormalizeServerURL(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		return strings.TrimRight(trimmed, "/")
	}
	return "https://" + strings.TrimRight(trimmed, "/")
}

// reportedHostname is what the orchestrator uses to name this probe when one
// token enrolls many hosts. An unreadable hostname is not fatal: the orchestrator
// falls back to a generated discriminator.
func reportedHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}

func runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "VulnaDash base URL")
	stateDir := fs.String("state-dir", "", "directory for agent state")
	serverCA := fs.String("server-ca", "", "PEM CA bundle used to verify VulnaDash")
	token := fs.String("token", "", "enrollment token (prefer VULNAAGENT_ENROLL_TOKEN)")
	tokenFile := fs.String(
		"token-file", "", "file containing the enrollment token; removed after a successful read",
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := loadConfig(*server, *stateDir, *serverCA)
	secret := *token
	if secret == "" {
		// Preferred: the token arrives in the environment so it does not linger in
		// a process listing or a service's recorded command line.
		secret = os.Getenv("VULNAAGENT_ENROLL_TOKEN")
	}
	if secret == "" {
		if path := *tokenFile; path != "" {
			// An installer cannot hand a token to a deferred action through the
			// environment, and putting it on the command line would leak it to the
			// process list and the MSI log. A short-lived file it can ACL is the
			// remaining option; consume and delete it so it does not outlive the
			// install.
			raw, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintf(stderr, "vulnaagent: cannot read the token file: %v\n", err)
				return 1
			}
			secret = strings.TrimSpace(string(raw))
			if removeErr := os.Remove(path); removeErr != nil {
				fmt.Fprintf(stderr, "vulnaagent: warning: token file not removed: %v\n", removeErr)
			}
		}
	}
	if secret == "" {
		fmt.Fprintln(stderr, "vulnaagent: an enrollment token is required")
		return 2
	}
	if cfg.ServerURL == "" {
		fmt.Fprintln(stderr, "vulnaagent: a server URL is required")
		return 2
	}

	store, err := storage.New(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	if store.IsEnrolled() {
		fmt.Fprintln(stderr, "vulnaagent: already enrolled; reset before enrolling again")
		return 1
	}

	httpClient, err := api.NewEnrollHTTPClient(cfg.ServerCAPath, cfg.InsecureSkipVerify)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	state, err := enrollment.EnrollAs(
		ctx, httpClient, cfg.ServerURL, secret, reportedHostname(), store,
	)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: enrollment failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "vulnaagent: enrolled as %s\n", state.ProbeID)
	fmt.Fprintln(stdout, "vulnaagent: awaiting administrator approval; no host is assessed until then")
	return 0
}

// runRequest asks an administrator to admit this machine, then waits.
//
// The counterpart to runEnroll. A token says an administrator authorized this
// install before it happened, which nobody is present to supply when a person
// double-clicks an installer. Here the machine asks instead, prints a code, and
// blocks until somebody in VulnaDash decides.
//
// The code is what makes the wait meaningful. It is derived from the public key
// this machine just generated, so matching it against the entry in VulnaDash
// confirms which key is about to be certified. A request that arrives from
// somewhere else — however convincingly it names itself — shows a different code.
func runRequest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "VulnaDash base URL")
	site := fs.String("site", "", "site code, as shown in VulnaDash")
	stateDir := fs.String("state-dir", "", "directory for agent state")
	serverCA := fs.String("server-ca", "", "PEM CA bundle used to verify VulnaDash")
	wait := fs.Bool("wait", true, "wait for the decision instead of returning after asking")
	pollInterval := fs.Duration("poll-interval", enrollment.DefaultPollInterval, "how often to check")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := loadConfig(*server, *stateDir, *serverCA)
	if cfg.ServerURL == "" {
		fmt.Fprintln(stderr, "vulnaagent: a server URL is required")
		return 2
	}
	siteCode := strings.TrimSpace(*site)
	if siteCode == "" {
		siteCode = strings.TrimSpace(os.Getenv("VULNAAGENT_SITE_CODE"))
	}
	if siteCode == "" {
		fmt.Fprintln(stderr, "vulnaagent: a site code is required")
		return 2
	}

	store, err := storage.New(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	if store.IsEnrolled() {
		fmt.Fprintln(stderr, "vulnaagent: already enrolled; reset before enrolling again")
		return 1
	}
	httpClient, err := api.NewEnrollHTTPClient(cfg.ServerCAPath, cfg.InsecureSkipVerify)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}

	// A request already on file is resumed rather than replaced. Asking again
	// would mean a new key, a new code on this screen, and a stale entry left in
	// the queue that no longer matches anything.
	pending, resumed, err := store.LoadPending()
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	ctx := context.Background()
	if !resumed || pending.ServerURL != strings.TrimRight(cfg.ServerURL, "/") {
		submitCtx, cancel := context.WithTimeout(ctx, time.Minute)
		pending, err = enrollment.Request(
			submitCtx, httpClient, cfg.ServerURL, siteCode, reportedHostname(), store,
		)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "vulnaagent: enrolment request failed: %v\n", err)
			return 1
		}
	}

	fmt.Fprintf(stdout, "\n  Verification code: %s\n\n", pending.VerificationCode)
	fmt.Fprintln(stdout, "  Approve this machine in VulnaDash, matching that code.")
	if !*wait {
		return 0
	}
	fmt.Fprintln(stdout, "  Waiting for approval...")

	state, err := enrollment.AwaitApproval(
		ctx, httpClient, pending, store, *pollInterval,
		func(status string) { fmt.Fprintf(stdout, "  %s\n", status) },
	)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "vulnaagent: approved and enrolled as %s\n", state.ProbeID)
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "directory for agent state")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := loadConfig("", *stateDir, "")
	store, err := storage.New(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	if !store.IsEnrolled() {
		// A machine waiting on approval is not enrolled, but saying only that
		// hides the one thing anyone needs from it. The tray shows this code, and
		// on a server with nobody logged in there is no tray to look at.
		if pending, ok, pendErr := store.LoadPending(); pendErr == nil && ok {
			fmt.Fprintf(stdout, "vulnaagent: awaiting approval; verification code %s\n",
				pending.VerificationCode)
			fmt.Fprintf(stdout, "vulnaagent: approve this machine in VulnaDash at %s\n",
				pending.ServerURL)
			return 0
		}
		fmt.Fprintln(stdout, "vulnaagent: not enrolled")
		return 0
	}
	state, err := store.LoadState()
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "vulnaagent: enrolled as %s (site %s) against %s\n",
		state.ProbeID, state.SiteID, state.ServerURL)
	return 0
}

func runRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "VulnaDash base URL")
	stateDir := fs.String("state-dir", "", "directory for agent state")
	serverCA := fs.String("server-ca", "", "PEM CA bundle used to verify VulnaDash")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := loadConfig(*server, *stateDir, *serverCA)

	// Under a service manager, stop requests arrive through the platform's own
	// control channel rather than as a signal, so the service path supplies its
	// own cancellation and calls Serve directly.
	if handled, code := runAsServiceIfManaged(cfg, stdout, stderr); handled {
		return code
	}

	// In a console, refuse rather than idle. Serve waits for an identity because a
	// service that exits has failed to start, and Windows Installer rolls the
	// install back — but a person who typed this wants to be told, not left
	// staring at a process that looks busy and is not.
	if store, err := storage.New(cfg.StateDir); err == nil && !store.IsEnrolled() {
		if _, pending, pendErr := store.LoadPending(); pendErr == nil && !pending {
			fmt.Fprintln(stderr,
				"vulnaagent: not enrolled; run 'vulnaagent enroll' or 'vulnaagent request' first")
			return 1
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Serve(ctx, cfg, stdout, stderr)
}

// Serve runs the agent until “ctx“ is cancelled or a stop is requested locally.
//
// Both the console path and the Windows service path funnel through here, so
// there is exactly one description of what running the agent means.
// completePendingEnrollment finishes an interactive enrolment the installer began.
//
// The installer asks and exits; the service waits. That split is what keeps a
// double-click install from blocking on a person in another room deciding whether
// to approve it, and it is also what lets a machine that was powered off during
// the decision pick the answer up at next boot.
//
// The verification code is republished on every poll so the tray can show it. On a
// machine installed by double-click there is no console output to read it from, so
// without this the person standing at the machine has nothing to match against.
func completePendingEnrollment(
	ctx context.Context, cfg config.Config, store *storage.Store, stdout, stderr io.Writer,
) error {
	pending, ok, err := store.LoadPending()
	if err != nil || !ok {
		return err
	}
	serverURL := pending.ServerURL
	if serverURL == "" {
		serverURL = cfg.ServerURL
	}
	httpClient, err := api.NewEnrollHTTPClient(cfg.ServerCAPath, cfg.InsecureSkipVerify)
	if err != nil {
		return err
	}

	publish := func(status string) {
		_ = WriteStatus(cfg.StateDir, Status{
			ServerURL:        serverURL,
			AwaitingApproval: true,
			VerificationCode: pending.VerificationCode,
			LastError:        status,
		})
	}
	fmt.Fprintf(stdout, "vulnaagent: awaiting approval; verification code %s\n", pending.VerificationCode)
	publish("waiting for approval")

	state, err := enrollment.AwaitApproval(
		ctx, httpClient, pending, store, enrollment.DefaultPollInterval, publish,
	)
	if err != nil {
		if errors.Is(err, enrollment.ErrRequestRejected) {
			// Not a transient failure and not something a restart fixes. Say so and
			// stop, rather than looping against a decision that will not change.
			fmt.Fprintf(stderr, "vulnaagent: %v; ask again with 'vulnaagent request'\n", err)
			_ = WriteStatus(cfg.StateDir, Status{ServerURL: serverURL, LastError: err.Error()})
		}
		return err
	}
	fmt.Fprintf(stdout, "vulnaagent: approved and enrolled as %s\n", state.ProbeID)
	return nil
}

// enrollmentRecheckInterval is how often an idle endpoint looks for an identity.
// Slow, because nothing arrives on its own: somebody has to run a command or an
// installer has to write a pending request.
const enrollmentRecheckInterval = 30 * time.Second

// waitForEnrollment blocks until this endpoint has an identity, and reports
// whether it got one.
//
// Exiting instead would be wrong twice over. A Windows service that stops because
// it has nothing to do yet has, as far as the control manager is concerned, failed
// to start — and Windows Installer treats that as a failed install and rolls the
// whole package back. An endpoint installed before anyone decided which VulnaDash
// it belongs to is a legitimate state, documented as such, and it must not take
// the installation down with it.
//
// So the service comes up, says what it is waiting for, and keeps waiting. It
// picks up an identity whenever one appears: an administrator running `enroll` or
// `request` later, or an approval landing on a request the installer already
// submitted.
func waitForEnrollment(
	ctx context.Context, cfg config.Config, store *storage.Store, stdout, stderr io.Writer,
) bool {
	announced := false
	for {
		if store.IsEnrolled() {
			return true
		}

		// An installer that waited for approval would hang until somebody opened a
		// browser and clicked. It submits the request and exits; finishing the wait
		// is this loop's job.
		if _, pending, err := store.LoadPending(); err == nil && pending {
			if err := completePendingEnrollment(ctx, cfg, store, stdout, stderr); err == nil {
				return true
			} else if ctx.Err() != nil {
				return false
			}
			// A denial or an expiry is not something a retry fixes, so fall through
			// and idle rather than spinning against a settled decision.
		}

		if !announced {
			fmt.Fprintln(stdout,
				"vulnaagent: not enrolled; waiting. Run 'vulnaagent request' or 'vulnaagent enroll' to join a VulnaDash.")
			announced = true
		}
		_ = WriteStatus(cfg.StateDir, Status{
			ServerURL: cfg.ServerURL,
			LastError: "not enrolled",
		})

		select {
		case <-ctx.Done():
			return false
		case <-time.After(enrollmentRecheckInterval):
		}
	}
}

func Serve(ctx context.Context, cfg config.Config, stdout, stderr io.Writer) int {
	store, err := storage.New(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	if !store.IsEnrolled() && !waitForEnrollment(ctx, cfg, store, stdout, stderr) {
		// Cancelled while waiting. A clean stop, not a failure.
		return 0
	}
	state, err := store.LoadState()
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = state.ServerURL
	}

	client, err := api.NewMTLSClient(
		cfg.ServerURL, state.ProbeID, store.CertPath(), store.KeyPath(),
		cfg.ServerCAPath, cfg.InsecureSkipVerify,
	)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}
	pubkey, err := policy.ParsePublicKey(state.SigningPublicKey)
	if err != nil {
		fmt.Fprintf(stderr, "vulnaagent: %v\n", err)
		return 1
	}

	// Exactly one worker. An agent's signed policy permits only this plugin, so
	// registering anything else would be unusable as well as wrong.
	workflow := scanners.NewWorkflow(windows_inventory.NewWorker())
	host := agent.New(client, store, pubkey, workflow)
	if q, err := queue.Open(
		filepath.Join(cfg.StateDir, "queue"), cfg.ResultQueueMaxBytes,
	); err == nil {
		// A laptop is offline more often than an appliance, so a durable queue is
		// the difference between a delayed result and a lost one.
		host.SetQueue(q)
	}

	if err := host.SyncPolicy(ctx); err != nil {
		fmt.Fprintf(stderr, "vulnaagent: initial policy sync failed: %v\n", err)
		// Fall back to the cached policy so a restart while offline still works.
		// With neither, jobs are refused at verification: there is no path where
		// an unverified job runs.
		if loaded, cacheErr := host.LoadCachedPolicy(); cacheErr != nil {
			fmt.Fprintf(stderr, "vulnaagent: cached policy unusable: %v\n", cacheErr)
		} else if !loaded {
			fmt.Fprintln(stderr, "vulnaagent: no local policy yet; jobs are refused until sync succeeds")
		}
	}

	return loop(ctx, host, client, cfg, store, state.ProbeID, stdout, stderr)
}

func loop(
	ctx context.Context,
	host *agent.Agent,
	client *api.Client,
	cfg config.Config,
	store *storage.Store,
	probeID string,
	stdout, stderr io.Writer,
) int {
	interval := time.Duration(cfg.HeartbeatIntervalSeconds) * time.Second
	hb := buildHeartbeat()
	var running *agent.RunningJob
	var pendingResult *executor.Result
	finalizeRetryDelay := time.Second
	var nextFinalizeAttempt time.Time
	status := Status{ProbeID: probeID, ServerURL: cfg.ServerURL}

	for {
		if stopped, reason := store.IsStopped(); stopped {
			fmt.Fprintf(stdout, "vulnaagent: stop requested (%s)\n", reason)
			break
		}
		if running != nil {
			if err := host.RenewLease(ctx, running); err != nil {
				fmt.Fprintf(stderr, "vulnaagent: lease renewal failed: %v\n", err)
			}
		}

		hb.PolicyHash = host.PolicyHash()
		backlog, backlogBytes := host.QueueBacklog()
		hb.Health["queue_backlog"] = backlog
		hb.Health["queue_backlog_bytes"] = backlogBytes

		resp, err := client.Heartbeat(ctx, hb)
		status.Connected = err == nil
		status.LastError = ""
		if err != nil {
			status.LastError = err.Error()
		} else {
			status.LastHeartbeatAt = time.Now().UTC().Format(time.RFC3339)
			status.AwaitingApproval = false
		}
		status.PendingUploads = backlog
		if writeErr := WriteStatus(cfg.StateDir, status); writeErr != nil {
			// Losing the status file costs the tray its display, not the agent its
			// function, so it must never interrupt reporting.
			fmt.Fprintf(stderr, "vulnaagent: status not published: %v\n", writeErr)
		}

		switch {
		case err == nil:
			if resp.HeartbeatIntervalSeconds > 0 {
				interval = time.Duration(resp.HeartbeatIntervalSeconds) * time.Second
			}
			if _, drainErr := host.DrainQueue(ctx); drainErr != nil {
				fmt.Fprintf(stderr, "vulnaagent: queue drain failed: %v\n", drainErr)
			}
			if resp.Policy.UpdateAvailable {
				if syncErr := host.SyncPolicy(ctx); syncErr != nil {
					fmt.Fprintf(stderr, "vulnaagent: policy sync failed: %v\n", syncErr)
				}
			}
			if running == nil {
				started, pollErr := host.PollAndStart(ctx)
				var rejected api.ErrRejected
				if errors.As(pollErr, &rejected) {
					fmt.Fprintf(stderr, "vulnaagent: rejected by orchestrator: %v\n", pollErr)
					return 1
				}
				if pollErr != nil {
					fmt.Fprintf(stderr, "vulnaagent: job poll failed: %v\n", pollErr)
				}
				running = started
			}
		default:
			var rejected api.ErrRejected
			if errors.As(err, &rejected) {
				// Revoked or disabled centrally: stop rather than keep polling.
				fmt.Fprintf(stderr, "vulnaagent: rejected by orchestrator: %v\n", err)
				return 1
			}
			// A heartbeat that fails because we are shutting down is not a fault
			// worth reporting. (A bare break here would leave the switch, not the
			// loop — the loop exit is the ctx check after the tick below.)
			if ctx.Err() == nil {
				fmt.Fprintf(stderr, "vulnaagent: heartbeat failed: %v\n", err)
			}
		}

		tick := interval
		if running != nil {
			// Poll faster while work is in flight so a short collection is not
			// held up by a minute-long heartbeat interval.
			tick = time.Second
			select {
			case result := <-running.Done():
				pendingResult = &result
			default:
			}
			if pendingResult != nil && !time.Now().Before(nextFinalizeAttempt) {
				if err := host.Finalize(ctx, running, *pendingResult); err != nil {
					fmt.Fprintf(stderr, "vulnaagent: finalize failed: %v\n", err)
					// Back off rather than retrying every tick. A finalize that
					// keeps failing is usually the orchestrator being unreachable,
					// and hammering it once a second helps nobody.
					nextFinalizeAttempt = time.Now().Add(finalizeRetryDelay)
					if finalizeRetryDelay < maxFinalizeRetryDelay {
						finalizeRetryDelay *= 2
					}
				} else {
					running = nil
					pendingResult = nil
					finalizeRetryDelay = time.Second
					nextFinalizeAttempt = time.Time{}
					status.LastReportAt = time.Now().UTC().Format(time.RFC3339)
				}
			}
		}

		select {
		case <-ctx.Done():
			if running != nil {
				running.Cancel()
			}
		case <-time.After(tick):
		}
		if ctx.Err() != nil {
			break
		}
	}
	fmt.Fprintln(stdout, "vulnaagent: shutting down")
	return 0
}

func buildHeartbeat() api.HeartbeatRequest {
	return api.HeartbeatRequest{
		AgentVersion:    buildinfo.Identity(),
		Hostname:        reportedHostname(),
		OperatingSystem: runtime.GOOS,
		Architecture:    runtime.GOARCH,
		// An agent advertises only what it can actually do. Notably absent is
		// every network scanner, which is also what its signed policy permits.
		Capabilities: []string{inventoryCapability},
		Health:       map[string]any{},
	}
}
