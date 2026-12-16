package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/policy"
)

func startTestBoledTLS13(t *testing.T, handler http.Handler) (url, caPath, wrongCAPath string) {
	t.Helper()

	mkCA := func(cn string) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, key
	}

	caPEM, caCert, caKey := mkCA("test-boled-ca")
	wrongPEM, _, _ := mkCA("wrong-ca")

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	caPath = filepath.Join(dir, "ca.pem")
	wrongCAPath = filepath.Join(dir, "wrong-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrongCAPath, wrongPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv.URL, caPath, wrongCAPath
}

func TestCLIVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version err: %v", err)
	}
	if strings.TrimSpace(out.String()) != "aion-guard 0.1.0" {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := run(context.Background(), []string{"--json", "version"}, &out, &errBuf); err != nil {
		t.Fatalf("version --json err: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode version json: %v", err)
	}
	if payload["version"] != "0.1.0" {
		t.Fatalf("unexpected json version: %+v", payload)
	}
}

func TestCLIStatus(t *testing.T) {
	const token = "cli-admin-token"
	srvURL, caPath, wrongCAPath := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{
				Status:             "ok",
				AuthRequired:       true,
				SignatureAlgorithm: "Ed25519+ML-DSA-65",
			})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS:           "linux",
				Version:      "0.2.0",
				Drivers:      []string{"microvm"},
				MicroVMReady: true,
				JudgeMode:    "human",
				BaseState:    "clean",
				GateURL:      "https://127.0.0.1:9443",
			})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{
				{RingID: "ring-1", DeviceLabel: "Phone", PublicKeyHex: "deadbeef"},
			})
		case "/approvals":
			_ = json.NewEncoder(w).Encode([]client.ApprovalRequest{})
		case "/v2/gate/events":
			_ = json.NewEncoder(w).Encode(client.GateEventsResponse{
				Events:       []client.GateEvent{},
				NextSeq:      5,
				Dropped:      0,
				ProxyEnabled: true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	var out, errBuf bytes.Buffer
	args := []string{"status", "--remote", srvURL, "--ca-cert", caPath, "--token", token}
	if err := run(context.Background(), args, &out, &errBuf); err != nil {
		t.Fatalf("status err: %v", err)
	}
	if !strings.Contains(out.String(), "Health:        ok") || !strings.Contains(out.String(), "Paired Rings:  1") {
		t.Fatalf("unexpected status output:\n%s", out.String())
	}

	// JSON mode.
	out.Reset()
	if err := run(context.Background(), append(args, "--json"), &out, &errBuf); err != nil {
		t.Fatalf("status --json err: %v", err)
	}
	var summary statusSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if summary.Health.Status != "ok" || len(summary.Rings) != 1 || summary.GateEvents.NextSeq != 5 {
		t.Fatalf("unexpected status json: %+v", summary)
	}

	// Wrong CA fails closed.
	out.Reset()
	badArgs := []string{"status", "--remote", srvURL, "--ca-cert", wrongCAPath, "--token", token}
	if err := run(context.Background(), badArgs, &out, &errBuf); err == nil {
		t.Fatal("expected status with wrong CA to fail")
	}
}

func TestCLIStatusAgentToken403Degradation(t *testing.T) {
	const agentToken = "cli-agent-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+agentToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.2.0", Drivers: []string{"microvm"}})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{})
		case "/approvals", "/v2/gate/events":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "admin token required"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	var out, errBuf bytes.Buffer
	args := []string{"status", "--remote", srvURL, "--ca-cert", caPath, "--token", agentToken}
	if err := run(context.Background(), args, &out, &errBuf); err != nil {
		t.Fatalf("status with agent token should degrade gracefully, got err: %v", err)
	}
	if !strings.Contains(out.String(), "Approvals:     admin_required") || !strings.Contains(out.String(), "Gate Events:   admin_required") {
		t.Fatalf("expected admin_required in human status output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), append(args, "--json"), &out, &errBuf); err != nil {
		t.Fatalf("status --json with agent token err: %v", err)
	}
	var summary statusSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if summary.ApprovalsStatus != "admin_required" || summary.GateEventsStatus != "admin_required" {
		t.Fatalf("expected admin_required statuses in JSON, got %+v", summary)
	}
}

func TestCLIPolicyCheck(t *testing.T) {
	const sentinelSecret = "sk-cli-secret-never-print-me"
	t.Setenv("CLI_TEST_SECRET", sentinelSecret)

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.openai.com"],
		"taintedPaths": [".env"],
		"taintAllowedHosts": ["api.openai.com"],
		"secrets": [{
			"header": "Authorization",
			"placeholder": "Bearer PHANTOM_GH",
			"realValue": "Bearer ${CLI_TEST_SECRET}",
			"allowedHosts": ["api.github.com"]
		}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	args := []string{
		"policy", "check", policyPath,
		"--check-env",
		"--test-host", "api.github.com",
		"--json",
	}
	if err := run(context.Background(), args, &out, &errBuf); err != nil {
		t.Fatalf("policy check err: %v", err)
	}
	if strings.Contains(out.String(), sentinelSecret) || strings.Contains(errBuf.String(), sentinelSecret) {
		t.Fatal("policy check leaked raw secret value")
	}
	var parsed policyCheckOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode policy check json: %v", err)
	}
	if !parsed.Valid || parsed.Simulation == nil || parsed.Simulation.Decision != policy.DecisionPhantomInject {
		t.Fatalf("unexpected policy check output: %+v", parsed)
	}

	// Tainted host check via -f flag.
	out.Reset()
	if err := run(context.Background(), []string{
		"policy", "check", "-f", policyPath, "--test-host", "api.github.com", "--tainted", "--json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("policy check tainted err: %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Simulation.Decision != policy.DecisionTaintBlock {
		t.Fatalf("expected TAINT_BLOCK, got %s", parsed.Simulation.Decision)
	}

	// Unknown field fails closed.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"allowHosts":[],"bogus":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"policy", "check", badPath}, &out, &errBuf); err == nil {
		t.Fatal("expected unknown field policy to fail")
	}
}

func TestCLIEventsOneShotAndFollow(t *testing.T) {
	const token = "events-token"
	var mu sync.Mutex
	var seenSince []uint64

	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v2/gate/events" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		since, _ := strconv.ParseUint(r.URL.Query().Get("since_seq"), 10, 64)
		mu.Lock()
		seenSince = append(seenSince, since)
		callNum := len(seenSince)
		mu.Unlock()

		var events []client.GateEvent
		nextSeq := since
		if since == 0 || callNum == 1 {
			events = append(events, client.GateEvent{
				Seq:        1,
				Timestamp:  "2026-12-16T00:00:00Z",
				BoxID:      "box-1",
				Method:     "GET",
				Host:       "api.github.com",
				TaintLevel: 0,
				Decision:   "ALLOW",
				Reason:     "allowlisted",
			})
			nextSeq = 2
		} else if since == 2 {
			events = append(events, client.GateEvent{
				Seq:        2,
				Timestamp:  "2026-12-16T00:00:01Z",
				BoxID:      "box-1",
				Method:     "POST",
				Host:       "evil.com",
				TaintLevel: 1,
				Decision:   "TAINT_BLOCK",
				Reason:     "tainted",
			})
			nextSeq = 3
		}
		_ = json.NewEncoder(w).Encode(client.GateEventsResponse{
			Events:       events,
			NextSeq:      nextSeq,
			Dropped:      0,
			ProxyEnabled: true,
		})
	}))

	// One-shot JSON.
	var out, errBuf bytes.Buffer
	err := run(context.Background(), []string{
		"events", "--remote", srvURL, "--ca-cert", caPath, "--token", token,
		"--limit", "10", "--box", "box-1", "--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("events one-shot err: %v", err)
	}
	var oneShot client.GateEventsResponse
	if err := json.Unmarshal(out.Bytes(), &oneShot); err != nil {
		t.Fatalf("decode one-shot json: %v", err)
	}
	if len(oneShot.Events) != 1 || oneShot.Events[0].Seq != 1 || oneShot.NextSeq != 2 {
		t.Fatalf("unexpected one-shot response: %+v", oneShot)
	}

	// Follow mode advancing since_seq until cancel.
	mu.Lock()
	seenSince = nil
	mu.Unlock()
	out.Reset()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	err = run(ctx, []string{
		"events", "--remote", srvURL, "--ca-cert", caPath, "--token", token,
		"--follow", "--interval", "15ms", "--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("events --follow err: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 NDJSON event lines, got %d:\n%s", len(lines), out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenSince) < 2 || seenSince[0] != 0 || seenSince[1] != 2 {
		t.Fatalf("expected since_seq to advance from 0 to 2, got %v", seenSince)
	}

	// --limit 0 fails closed.
	out.Reset()
	err = run(context.Background(), []string{
		"events", "--remote", srvURL, "--ca-cert", caPath, "--token", token, "--limit", "0",
	}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "--limit must be greater than 0") {
		t.Fatalf("expected --limit 0 error, got %v", err)
	}
}
