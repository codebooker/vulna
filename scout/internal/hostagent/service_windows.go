//go:build windows

package hostagent

import (
	"context"
	"fmt"
	"io"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/codebooker/vulna/scout/internal/config"
)

// ServiceName is the Windows service identity. It is also the event-log source,
// so changing it orphans previously written events.
const ServiceName = "VulnaAgent"

// ServiceDisplayName and ServiceDescription are what an administrator sees in
// services.msc. The description states the scope limit explicitly, because the
// person auditing a machine's services is exactly who needs to know that this one
// only reads its own host.
const (
	ServiceDisplayName = "Vulna Agent"
	ServiceDescription = "Reports this computer's installed software and patch level " +
		"to VulnaDash. Read-only, and scoped to this host only."
)

// serviceHandler adapts the agent's run loop to the service control manager.
type serviceHandler struct {
	cfg            config.Config
	stdout, stderr io.Writer
	exitCode       int
}

// Execute satisfies svc.Handler.
//
// The control manager, not a signal, decides when to stop, so cancellation is
// wired to Stop/Shutdown here. Interrogate must be answered or the service is
// reported as unresponsive.
func (h *serviceHandler) Execute(
	_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status,
) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan int, 1)
	go func() { done <- Serve(ctx, h.cfg, h.stdout, h.stderr) }()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case code := <-done:
			// Both a local stop and an orchestrator refusal (a revoked endpoint)
			// are terminal by design, so report a clean stop. A nonzero code here
			// is a *Win32* error: it marks the service failed and fires the
			// configured restart actions, reconnecting an endpoint that was just
			// told to go away. The reason goes to the event log instead.
			h.exitCode = code
			changes <- svc.Status{State: svc.StopPending}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				// Wait for the loop to finish so an in-flight result is uploaded
				// or durably queued before the process goes away.
				h.exitCode = <-done
				return false, 0
			default:
				// Unexpected controls are ignored: the service accepts only stop
				// and shutdown, so anything else is not ours to act on.
			}
		}
	}
}

// runAsServiceIfManaged runs under the service control manager when the process
// was started by it, and reports that it did so.
//
// Detection is delegated to the platform rather than inferred from a flag, so the
// same binary and the same arguments work both from a console and as a service.
func runAsServiceIfManaged(cfg config.Config, stdout, stderr io.Writer) (bool, int) {
	managed, err := svc.IsWindowsService()
	if err != nil || !managed {
		return false, 0
	}
	handler := &serviceHandler{cfg: cfg, stdout: stdout, stderr: stderr}
	// Once running under the control manager there is no console to write to, so
	// diagnostics go to the event log instead.
	if elog, err := eventlog.Open(ServiceName); err == nil {
		defer elog.Close()
		handler.stdout = &eventLogWriter{log: elog, info: true}
		handler.stderr = &eventLogWriter{log: elog}
	}
	if err := svc.Run(ServiceName, handler); err != nil {
		fmt.Fprintf(stderr, "vulnaagent: service failed: %v\n", err)
		return true, 1
	}
	return true, handler.exitCode
}

// eventLogWriter sends the agent's diagnostics to the Windows event log.
type eventLogWriter struct {
	log  *eventlog.Log
	info bool
}

// The event identifiers are arbitrary but must be stable: an administrator
// filtering the log keys on them.
const (
	eventIDInfo  = 1
	eventIDError = 2
)

func (w *eventLogWriter) Write(p []byte) (int, error) {
	message := string(p)
	if w.info {
		_ = w.log.Info(eventIDInfo, message)
	} else {
		_ = w.log.Error(eventIDError, message)
	}
	return len(p), nil
}

// InstallService registers the agent with the service control manager.
//
// Called by the installer rather than by an operator. The service runs as
// LocalSystem because reading HKLM software inventory for every user requires it;
// it is also why the agent launches no child processes and accepts no target but
// its own host.
func InstallService(executablePath string, stdout io.Writer) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer manager.Disconnect()

	if existing, err := manager.OpenService(ServiceName); err == nil {
		existing.Close()
		return fmt.Errorf("service %s is already installed", ServiceName)
	}

	service, err := manager.CreateService(ServiceName, executablePath, mgr.Config{
		DisplayName: ServiceDisplayName,
		Description: ServiceDescription,
		StartType:   mgr.StartAutomatic,
	}, "run")
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer service.Close()

	// Registering the event-log source is best effort: a failure here costs
	// diagnostics, not function, so it must not fail the install.
	if err := eventlog.InstallAsEventCreate(
		ServiceName, eventlog.Info|eventlog.Warning|eventlog.Error,
	); err != nil {
		fmt.Fprintf(stdout, "vulnaagent: event log source not registered: %v\n", err)
	}
	fmt.Fprintf(stdout, "vulnaagent: installed service %s\n", ServiceName)
	return nil
}

// UninstallService removes the service registration. Enrollment state is left
// alone: removing the service is not the same as retiring the endpoint, and
// deleting its identity here would strand the probe record centrally.
func UninstallService(stdout io.Writer) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", ServiceName)
	}
	defer service.Close()

	if err := service.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	_ = eventlog.Remove(ServiceName)
	fmt.Fprintf(stdout, "vulnaagent: removed service %s\n", ServiceName)
	return nil
}

func serviceSupported() bool { return true }
