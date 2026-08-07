package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// signDoc signs an arbitrary document with a fresh key and returns both, so each
// test exercises the real verify-then-parse path rather than constructing a
// Policy struct directly. A struct built by hand would skip compile(), which is
// where the self-scope invariants are enforced.
func signDoc(t *testing.T, payload map[string]any) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := canonicalBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	signed := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		signed[k] = v
	}
	signed["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	doc, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return doc, pub
}

// agentPolicyDoc mirrors what the orchestrator issues to a VulnaAgent.
func agentPolicyDoc() map[string]any {
	return map[string]any{
		"schema_version":             json.Number("1"),
		"policy_version":             json.Number("0"),
		"probe_id":                   "p-agent",
		"site_id":                    "s1",
		"target_mode":                TargetModeSelf,
		"approved_cidrs":             []any{},
		"denied_cidrs":               []any{},
		"allow_public_addresses":     false,
		"allowed_modes":              []any{"vulnerability_assessment"},
		"allowed_plugins":            []any{"windows_inventory"},
		"active_web_scans_allowed":   false,
		"credentialed_scans_allowed": false,
		"limits": map[string]any{
			"max_hosts": json.Number("1"), "max_parallel_hosts": json.Number("1"),
			"max_packets_per_second": json.Number("1"), "max_duration_seconds": json.Number("900"),
		},
	}
}

func parseSigned(t *testing.T, payload map[string]any) (*Policy, error) {
	t.Helper()
	doc, pub := signDoc(t, payload)
	return Parse(doc, pub)
}

func TestPolicyWithoutTargetModeDefaultsToCIDR(t *testing.T) {
	// An orchestrator that predates target modes sends no field; the CIDR model
	// it has always used must continue to apply.
	p, err := Parse([]byte(vectorDoc), vectorKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if p.TargetMode != TargetModeCIDR {
		t.Errorf("TargetMode = %q, want %q", p.TargetMode, TargetModeCIDR)
	}
	if err := p.AllowsTarget("10.20.0.5"); err != nil {
		t.Errorf("in-scope target should still be allowed: %v", err)
	}
}

func TestUnknownTargetModeIsRejected(t *testing.T) {
	doc := agentPolicyDoc()
	doc["target_mode"] = "everything"

	if _, err := parseSigned(t, doc); err == nil {
		t.Fatal("expected an unrecognized target_mode to be refused, not defaulted")
	}
}

func TestSelfPolicyRejectsSmuggledNetworkRanges(t *testing.T) {
	for _, field := range []string{"approved_cidrs", "denied_cidrs"} {
		doc := agentPolicyDoc()
		doc[field] = []any{"10.0.0.0/8"}
		if _, err := parseSigned(t, doc); err == nil {
			t.Errorf("self-scoped policy carrying %s should be refused", field)
		}
	}
}

func TestSelfPolicyRejectsPublicAddresses(t *testing.T) {
	doc := agentPolicyDoc()
	doc["allow_public_addresses"] = true

	if _, err := parseSigned(t, doc); err == nil {
		t.Fatal("self-scoped policy allowing public addresses should be refused")
	}
}

func TestSelfModeAllowsOnlyItsOwnHost(t *testing.T) {
	p, err := parseSigned(t, agentPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}

	allowed := []string{"127.0.0.1", "127.0.0.1/32", "127.0.0.53", "::1"}
	for _, target := range allowed {
		if err := p.AllowsTarget(target); err != nil {
			t.Errorf("AllowsTarget(%q) = %v, want nil", target, err)
		}
	}

	// Another host, a private range, a public address, and the loopback range as
	// a whole must all be refused — the agent has no network authority at all.
	refused := []string{
		"10.0.0.5",
		"192.168.1.1",
		"8.8.8.8",
		"127.0.0.0/8",
		"0.0.0.0/0",
		"::/0",
	}
	for _, target := range refused {
		if err := p.AllowsTarget(target); err == nil {
			t.Errorf("AllowsTarget(%q) = nil, want refusal", target)
		}
	}
}

func TestSelfModePermitsOnlyTheInventoryPlugin(t *testing.T) {
	p, err := parseSigned(t, agentPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}

	inventory := []map[string]any{{"stage": "inventory", "plugin": "windows_inventory"}}
	if err := p.AllowsWorkflow(inventory); err != nil {
		t.Errorf("inventory workflow should be permitted: %v", err)
	}
	for _, scanner := range []string{"nmap", "nuclei", "testssl", "zap", "metasploit"} {
		workflow := []map[string]any{{"stage": "discovery", "plugin": scanner}}
		if err := p.AllowsWorkflow(workflow); err == nil {
			t.Errorf("plugin %q should not be permitted by an agent policy", scanner)
		}
	}
}

// signedJob signs a job envelope bound to the agent policy above.
func signedJob(t *testing.T, targets []any) ([]byte, ed25519.PublicKey) {
	t.Helper()
	return signDoc(t, map[string]any{
		"schema_version":  json.Number("1"),
		"job_id":          "job-agent-1",
		"probe_id":        "p-agent",
		"site_id":         "s1",
		"mode":            "vulnerability_assessment",
		"profile_version": json.Number("1"),
		"policy_version":  json.Number("0"),
		"not_before":      "2020-01-01T00:00:00+00:00",
		"expires_at":      "2030-01-01T00:00:00+00:00",
		"targets":         targets,
		"workflow": []any{
			map[string]any{"stage": "inventory", "plugin": "windows_inventory"},
		},
		"limits": map[string]any{
			"max_hosts": json.Number("1"), "max_parallel_hosts": json.Number("1"),
			"max_packets_per_second": json.Number("1"), "max_duration_seconds": json.Number("900"),
		},
	})
}

// The end-to-end check that matters: a correctly signed job whose target is not
// this host is still refused, because scope is enforced independently of the
// signature. A compromised orchestrator can sign anything; it cannot widen scope.
func TestVerifyJobUnderSelfPolicyRefusesAnotherHost(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	policy, err := parseSigned(t, agentPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}

	ownHost, pub := signedJob(t, []any{"127.0.0.1/32"})
	if _, err := VerifyJob(ownHost, pub, policy, now); err != nil {
		t.Fatalf("a job targeting this host should verify: %v", err)
	}

	for _, target := range []string{"10.20.0.5/32", "192.168.1.0/24", "8.8.8.8/32"} {
		doc, key := signedJob(t, []any{target})
		if _, err := VerifyJob(doc, key, policy, now); err == nil {
			t.Errorf("validly signed job targeting %s should be refused", target)
		}
	}
}

func TestVerifyJobUnderSelfPolicyRefusesAScannerPlugin(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	policy, err := parseSigned(t, agentPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}
	doc, pub := signDoc(t, map[string]any{
		"schema_version":  json.Number("1"),
		"job_id":          "job-agent-2",
		"probe_id":        "p-agent",
		"site_id":         "s1",
		"mode":            "vulnerability_assessment",
		"profile_version": json.Number("1"),
		"policy_version":  json.Number("0"),
		"not_before":      "2020-01-01T00:00:00+00:00",
		"expires_at":      "2030-01-01T00:00:00+00:00",
		"targets":         []any{"127.0.0.1/32"},
		"workflow": []any{
			map[string]any{"stage": "discovery", "plugin": "nmap"},
		},
		"limits": map[string]any{
			"max_hosts": json.Number("1"), "max_parallel_hosts": json.Number("1"),
			"max_packets_per_second": json.Number("1"), "max_duration_seconds": json.Number("900"),
		},
	})

	if _, err := VerifyJob(doc, pub, policy, now); err == nil {
		t.Fatal("a job asking an agent to run nmap should be refused")
	}
}

func TestVerifyJobUnderSelfPolicyRefusesCredentialEnvelope(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	policy, err := parseSigned(t, agentPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}
	doc, pub := signDoc(t, map[string]any{
		"schema_version":  json.Number("1"),
		"job_id":          "job-agent-3",
		"probe_id":        "p-agent",
		"site_id":         "s1",
		"mode":            "vulnerability_assessment",
		"profile_version": json.Number("1"),
		"policy_version":  json.Number("0"),
		"not_before":      "2020-01-01T00:00:00+00:00",
		"expires_at":      "2030-01-01T00:00:00+00:00",
		"targets":         []any{"127.0.0.1/32"},
		"workflow": []any{
			map[string]any{"stage": "inventory", "plugin": "windows_inventory"},
		},
		"limits": map[string]any{
			"max_hosts": json.Number("1"), "max_parallel_hosts": json.Number("1"),
			"max_packets_per_second": json.Number("1"), "max_duration_seconds": json.Number("900"),
		},
		"credential_envelope": map[string]any{
			"ephemeral_public_key": "AAAA", "nonce": "BBBB", "ciphertext": "CCCC",
		},
	})

	if _, err := VerifyJob(doc, pub, policy, now); err == nil {
		t.Fatal("an agent must refuse a credential envelope its policy did not permit")
	}
}
