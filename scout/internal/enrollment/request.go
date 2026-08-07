package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/codebooker/vulna/scout/internal/storage"
)

// Interactive enrolment: ask, then wait for an administrator to approve.
//
// The token-gated path in enrollment.go needs an administrator to have authorized
// the install in advance, which is exactly right for an unattended fleet push and
// impossible when somebody is standing at a machine double-clicking an installer.
// This is the other half of that: the endpoint asks, and an administrator decides
// afterwards.
//
// What makes the wait safe is that the endpoint's private key never leaves the
// machine. It generates a key, submits only a CSR, and shows a verification code
// derived from that key's fingerprint. An administrator who matches the code on
// this screen against the one in VulnaDash is confirming they are certifying
// *this* machine's key. A look-alike request from elsewhere carries a different
// key and therefore shows a different code, which is why nothing here depends on
// the hostname the endpoint reports.

// DefaultPollInterval is how often a waiting endpoint asks whether it has been
// decided. Slow enough that a fleet powering on together does not become a load
// problem, fast enough that an administrator clicking approve sees the machine
// finish while they are still looking at it.
const DefaultPollInterval = 5 * time.Second

// ErrRequestRejected reports that an administrator denied the request, or that it
// lapsed before anyone decided it. Either way the endpoint must ask again with a
// fresh key rather than keep waiting.
var ErrRequestRejected = errors.New("enrolment request was not approved")

type enrollmentRequestCreate struct {
	SiteCode string `json:"site_code"`
	CSRPEM   string `json:"csr_pem"`
	Hostname string `json:"hostname,omitempty"`
}

type enrollmentRequestCreated struct {
	RequestID        string `json:"request_id"`
	VerificationCode string `json:"verification_code"`
	Status           string `json:"status"`
	ExpiresAt        string `json:"expires_at"`
}

type enrollmentRequestPoll struct {
	Status     string          `json:"status"`
	Enrollment *enrollResponse `json:"enrollment"`
}

// Request submits an enrolment request for this machine and records it locally.
//
// The generated private key is written to disk before the request is sent, so
// that a machine restarted while waiting resumes the same request instead of
// abandoning its key and leaving an entry nobody can match in the approval queue.
func Request(
	ctx context.Context,
	client *http.Client,
	serverURL, siteCode, hostname string,
	store *storage.Store,
) (storage.Pending, error) {
	var pending storage.Pending

	key, keyPEM, err := GenerateKey()
	if err != nil {
		return pending, err
	}
	csrPEM, err := CreateCSR(key)
	if err != nil {
		return pending, err
	}
	if err := store.SaveKey(keyPEM); err != nil {
		return pending, err
	}

	// No credential-encryption key is offered here. Interactive enrolment produces
	// an agent, and an agent is refused credentialed jobs outright, so handing the
	// orchestrator a key it must never use would only obscure that.
	payload, err := json.Marshal(enrollmentRequestCreate{
		SiteCode: siteCode,
		CSRPEM:   string(csrPEM),
		Hostname: hostname,
	})
	if err != nil {
		return pending, fmt.Errorf("encode enrolment request: %w", err)
	}

	base := strings.TrimRight(serverURL, "/")
	body, status, err := postJSON(ctx, client, base+"/api/v1/probes/enrollment-requests", payload)
	if err != nil {
		return pending, err
	}
	if status != http.StatusCreated {
		return pending, fmt.Errorf("enrolment request rejected: status %d: %s", status, body)
	}

	var created enrollmentRequestCreated
	if err := json.Unmarshal(body, &created); err != nil {
		return pending, fmt.Errorf("parse enrolment request response: %w", err)
	}
	if created.RequestID == "" || created.VerificationCode == "" {
		return pending, errors.New("enrolment request response missing its identifier or code")
	}

	pending = storage.Pending{
		RequestID:        created.RequestID,
		VerificationCode: created.VerificationCode,
		ServerURL:        base,
		SiteCode:         siteCode,
		ExpiresAt:        created.ExpiresAt,
		RequestedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		return pending, err
	}
	return pending, nil
}

// AwaitApproval polls until an administrator decides, then persists the issued
// material and returns the resulting state.
//
// It returns ErrRequestRejected if the request is denied or expires. A transport
// failure is not a decision, so it is retried rather than treated as one: a
// laptop that loses its network while waiting should still finish enrolling when
// the network returns.
func AwaitApproval(
	ctx context.Context,
	client *http.Client,
	pending storage.Pending,
	store *storage.Store,
	interval time.Duration,
	onWait func(status string),
) (storage.State, error) {
	var state storage.State
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	keyPEM, err := store.LoadKey()
	if err != nil {
		return state, fmt.Errorf("read local key for pending enrolment: %w", err)
	}
	url := fmt.Sprintf(
		"%s/api/v1/probes/enrollment-requests/%s/status",
		strings.TrimRight(pending.ServerURL, "/"),
		pending.RequestID,
	)

	for {
		status, response, err := pollOnce(ctx, client, url)
		switch {
		case err != nil:
			// Reachability is not a decision. Report it and keep waiting.
			if onWait != nil {
				onWait("waiting (" + err.Error() + ")")
			}
		case status == "approved" && response != nil:
			if err := store.ClearPending(); err != nil {
				return state, err
			}
			return persist(store, keyPEM, nil, *response, pending.ServerURL)
		case status == "denied", status == "expired":
			if err := store.ClearPending(); err != nil {
				return state, err
			}
			return state, fmt.Errorf("%w: %s", ErrRequestRejected, status)
		default:
			if onWait != nil {
				onWait(status)
			}
		}

		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// pollOnce asks once whether the request has been decided.
func pollOnce(
	ctx context.Context, client *http.Client, url string,
) (string, *enrollResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode == http.StatusNotFound {
		// The orchestrator has no record of this request — most likely a server
		// that was rebuilt. Waiting forever would be worse than starting over.
		return "expired", nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var polled enrollmentRequestPoll
	if err := json.Unmarshal(body, &polled); err != nil {
		return "", nil, fmt.Errorf("parse enrolment status: %w", err)
	}
	if polled.Status == "approved" {
		if polled.Enrollment == nil || polled.Enrollment.CertificatePEM == "" {
			return "", nil, errors.New("approved response carried no certificate")
		}
		return polled.Status, polled.Enrollment, nil
	}
	return polled.Status, nil, nil
}

func postJSON(
	ctx context.Context, client *http.Client, url string, payload []byte,
) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("enrolment request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return body, resp.StatusCode, nil
}
