package enrollment

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codebooker/vulna/scout/internal/storage"
)

// requestServer stands in for VulnaDash: it records the submitted CSR and returns
// whatever decision the test has set.
type requestServer struct {
	mu        sync.Mutex
	submitted enrollmentRequestCreate
	submits   int
	status    string
	polls     int
	notFound  bool
}

func (s *requestServer) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/probes/enrollment-requests":
			s.submits++
			if err := json.NewDecoder(r.Body).Decode(&s.submitted); err != nil {
				t.Errorf("decode submission: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(enrollmentRequestCreated{
				RequestID:        "11111111-1111-1111-1111-111111111111",
				VerificationCode: "7425-139A",
				Status:           "pending",
				ExpiresAt:        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})

		case strings.HasSuffix(r.URL.Path, "/status"):
			s.polls++
			if s.notFound {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body := enrollmentRequestPoll{Status: s.status}
			if s.status == "approved" {
				body.Enrollment = &enrollResponse{
					ProbeID:                "22222222-2222-2222-2222-222222222222",
					SiteID:                 "33333333-3333-3333-3333-333333333333",
					CertificatePEM:         "-----BEGIN CERTIFICATE-----\nissued\n-----END CERTIFICATE-----\n",
					CACertificatePEM:       "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
					CertificateFingerprint: "aa:bb",
					SigningPublicKeyB64:    "c2lnbmluZw==",
				}
			}
			_ = json.NewEncoder(w).Encode(body)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func (s *requestServer) setStatus(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func newStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestRequestSubmitsOnlyACSRAndKeepsTheKeyLocal(t *testing.T) {
	backend := &requestServer{status: "pending"}
	srv := httptest.NewServer(backend.handler(t))
	defer srv.Close()
	store := newStore(t)

	pending, err := Request(
		context.Background(), srv.Client(), srv.URL, "HQ", "FINANCE-PC-04", store,
	)
	if err != nil {
		t.Fatal(err)
	}
	if pending.VerificationCode != "7425-139A" || pending.RequestID == "" {
		t.Fatalf("unexpected pending state: %+v", pending)
	}

	backend.mu.Lock()
	submitted := backend.submitted
	backend.mu.Unlock()

	if submitted.SiteCode != "HQ" || submitted.Hostname != "FINANCE-PC-04" {
		t.Errorf("unexpected submission: %+v", submitted)
	}
	// The private key must never be part of what is sent. Only a CSR is, and it
	// must be a real one — a request the orchestrator cannot verify proves nothing
	// about who holds the key.
	if strings.Contains(submitted.CSRPEM, "PRIVATE KEY") {
		t.Fatal("submission contained private key material")
	}
	block, _ := pem.Decode([]byte(submitted.CSRPEM))
	if block == nil {
		t.Fatal("submitted CSR did not decode")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("submitted CSR signature invalid: %v", err)
	}

	// The key is on disk before the wait begins, so a restart can resume.
	if _, err := store.LoadKey(); err != nil {
		t.Errorf("key was not persisted before waiting: %v", err)
	}
	if _, ok, _ := store.LoadPending(); !ok {
		t.Error("pending request was not recorded")
	}
	if store.IsEnrolled() {
		t.Error("asking must not by itself count as enrolled")
	}
}

func TestAwaitApprovalPersistsOnlyAfterApproval(t *testing.T) {
	backend := &requestServer{status: "pending"}
	srv := httptest.NewServer(backend.handler(t))
	defer srv.Close()
	store := newStore(t)

	pending, err := Request(context.Background(), srv.Client(), srv.URL, "HQ", "pc", store)
	if err != nil {
		t.Fatal(err)
	}

	// Flip to approved once the endpoint has seen "pending" at least once, so the
	// test covers the waiting path rather than an immediate answer.
	var once sync.Once
	state, err := AwaitApproval(
		context.Background(), srv.Client(), pending, store, time.Millisecond,
		func(string) { once.Do(func() { backend.setStatus("approved") }) },
	)
	if err != nil {
		t.Fatal(err)
	}
	if state.ProbeID != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("unexpected probe id %q", state.ProbeID)
	}
	if state.ServerURL != strings.TrimRight(srv.URL, "/") {
		t.Errorf("unexpected server url %q", state.ServerURL)
	}
	if !store.IsEnrolled() {
		t.Error("approved endpoint should be enrolled")
	}
	if _, ok, _ := store.LoadPending(); ok {
		t.Error("a decided request should not still be pending")
	}
}

func TestAwaitApprovalReportsDenialAndExpiry(t *testing.T) {
	for _, decision := range []string{"denied", "expired"} {
		t.Run(decision, func(t *testing.T) {
			backend := &requestServer{status: decision}
			srv := httptest.NewServer(backend.handler(t))
			defer srv.Close()
			store := newStore(t)

			pending, err := Request(context.Background(), srv.Client(), srv.URL, "HQ", "pc", store)
			if err != nil {
				t.Fatal(err)
			}
			_, err = AwaitApproval(
				context.Background(), srv.Client(), pending, store, time.Millisecond, nil,
			)
			if !errors.Is(err, ErrRequestRejected) {
				t.Fatalf("expected rejection, got %v", err)
			}
			if store.IsEnrolled() {
				t.Error("a refused request must not leave the endpoint enrolled")
			}
			// Cleared, so the endpoint asks afresh rather than polling a decision
			// that will never change.
			if _, ok, _ := store.LoadPending(); ok {
				t.Error("a refused request should not still be pending")
			}
		})
	}
}

func TestAwaitApprovalTreatsAnUnknownRequestAsExpired(t *testing.T) {
	backend := &requestServer{status: "pending"}
	srv := httptest.NewServer(backend.handler(t))
	defer srv.Close()
	store := newStore(t)

	pending, err := Request(context.Background(), srv.Client(), srv.URL, "HQ", "pc", store)
	if err != nil {
		t.Fatal(err)
	}
	// A rebuilt orchestrator has no record of the request. Waiting forever would
	// be worse than starting over.
	backend.mu.Lock()
	backend.notFound = true
	backend.mu.Unlock()

	if _, err := AwaitApproval(
		context.Background(), srv.Client(), pending, store, time.Millisecond, nil,
	); !errors.Is(err, ErrRequestRejected) {
		t.Fatalf("expected rejection, got %v", err)
	}
}

func TestAwaitApprovalKeepsWaitingThroughATransportFailure(t *testing.T) {
	backend := &requestServer{status: "pending"}
	srv := httptest.NewServer(backend.handler(t))
	store := newStore(t)

	pending, err := Request(context.Background(), srv.Client(), srv.URL, "HQ", "pc", store)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	srv.Close() // the network goes away mid-wait

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	waits := 0
	_, err = AwaitApproval(
		ctx, client, pending, store, time.Millisecond, func(string) { waits++ },
	)
	// Unreachable is not a decision: the endpoint should still be waiting when the
	// context runs out, not have concluded it was refused.
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected to still be waiting, got %v", err)
	}
	if errors.Is(err, ErrRequestRejected) {
		t.Fatal("an unreachable server must not read as a refusal")
	}
	if waits == 0 {
		t.Error("expected the wait to be reported")
	}
	if _, ok, _ := store.LoadPending(); !ok {
		t.Error("the request should survive a transport failure")
	}
}
