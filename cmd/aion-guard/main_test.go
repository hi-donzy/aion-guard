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
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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
		case "/v2/gate/connectors":
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{
				Connectors: []client.ConnectorSummary{{Name: "git", Source: "policy"}},
			})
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
	if summary.Health.Status != "ok" || len(summary.Rings) != 1 || summary.GateEvents.NextSeq != 5 || summary.ConnectorsStatus != "ok" || len(summary.Connectors.Connectors) != 1 {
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
		case "/approvals", "/v2/gate/connectors", "/v2/gate/events":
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
	if !strings.Contains(out.String(), "Approvals:     admin_required") ||
		!strings.Contains(out.String(), "Connectors:    admin_required") ||
		!strings.Contains(out.String(), "Gate Events:   admin_required") {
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
	if summary.ApprovalsStatus != "admin_required" || summary.ConnectorsStatus != "admin_required" || summary.GateEventsStatus != "admin_required" {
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

func TestCLIWrapDryRunAndExec(t *testing.T) {
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/architecture" {
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				GateURL: "https://203.0.113.55:9443",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	dir := t.TempDir()
	agentTokenFile := filepath.Join(dir, "agent-token")
	if err := os.WriteFile(agentTokenFile, []byte("agent-tok-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ANTHROPIC_API_KEY", "real-secret-must-be-scrubbed")
	t.Setenv("CUSTOM_KEEP_API_KEY", "keep-value")

	// Dry-run with gate_url auto-discovery from /v2/architecture and redacted BOLE_TOKEN.
	var out, errBuf bytes.Buffer
	err := run(context.Background(), []string{
		"wrap",
		"--remote", srvURL,
		"--ca-cert", caPath,
		"--token", "admin-token",
		"--agent-token-file", agentTokenFile,
		"--keep-env", "CUSTOM_KEEP_API_KEY",
		"--placeholder", "OPENAI_API_KEY=PHANTOM_CUSTOM_OPENAI",
		"--dry-run",
		"--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --dry-run err: %v", err)
	}
	if strings.Contains(out.String(), "agent-tok-from-file") || strings.Contains(out.String(), "real-secret-must-be-scrubbed") {
		t.Fatal("wrap --dry-run leaked secret or raw agent token")
	}
	var dryOut wrapDryRunOutput
	if err := json.Unmarshal(out.Bytes(), &dryOut); err != nil {
		t.Fatalf("decode wrap dry-run json: %v", err)
	}
	if dryOut.GateURL != "https://203.0.113.55:9443" {
		t.Fatalf("unexpected discovered GateURL: %q", dryOut.GateURL)
	}
	if dryOut.Injected["BOLE_TOKEN"] != "[REDACTED]" || dryOut.Injected["OPENAI_API_KEY"] != "PHANTOM_CUSTOM_OPENAI" {
		t.Fatalf("unexpected injected map: %+v", dryOut.Injected)
	}

	// Human --dry-run output is sorted deterministically and redacts BOLE_TOKEN.
	out.Reset()
	err = run(context.Background(), []string{
		"wrap",
		"--gate-url", "https://203.0.113.55:9443",
		"--agent-token-file", agentTokenFile,
		"--dry-run",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --dry-run human err: %v", err)
	}
	if strings.Contains(out.String(), "agent-tok-from-file") {
		t.Fatal("wrap --dry-run human output leaked raw agent token")
	}
	var injectedLines []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "  ") {
			injectedLines = append(injectedLines, line)
		}
	}
	if len(injectedLines) == 0 {
		t.Fatalf("expected injected lines in human dry-run output:\n%s", out.String())
	}
	for i := 1; i < len(injectedLines); i++ {
		if injectedLines[i-1] > injectedLines[i] {
			t.Fatalf("injected lines not sorted: %v", injectedLines)
		}
	}

	// Missing command without --dry-run fails closed.
	out.Reset()
	if err := run(context.Background(), []string{"wrap", "--gate-url", "http://127.0.0.1:9443"}, &out, &errBuf); err == nil {
		t.Fatal("expected wrap without command to fail")
	}

	// Subprocess execution propagates exit code.
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	out.Reset()
	err = run(context.Background(), []string{
		"wrap", "--gate-url", "http://127.0.0.1:9443", "--", shPath, "-c", "printf ok; exit 5",
	}, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 5 {
		t.Fatalf("expected exitCodeError(5), got %v", err)
	}
	if out.String() != "ok" {
		t.Fatalf("expected subprocess stdout ok, got %q", out.String())
	}
}

func TestCLIWrapSessionLifecycle(t *testing.T) {
	t.Setenv("BOLE_REMOTE", "")
	t.Setenv("BOLE_GATE_URL", "")
	t.Setenv("BOLE_REPO_DIR", "")
	t.Setenv("preview_ephemeral_token_API_KEY", "real-secret")

	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}

	type revokeRecord struct {
		method string
		query  string
		body   string
	}
	var mu sync.Mutex
	var createReqs []client.GateSessionRequest
	var revokeReqs []revokeRecord
	tokenSeq := 0

	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wrap-admin" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				GateURL: "https://203.0.113.77:9443",
			})
		case r.URL.Path == "/v2/gate/sessions" && r.Method == http.MethodPost:
			var req client.GateSessionRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode create request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			createReqs = append(createReqs, req)
			tokenSeq++
			tok := "eph_live_tok_" + strconv.Itoa(tokenSeq)
			sid := req.SessionID
			if sid == "" {
				sid = "wrap-auto-" + strconv.Itoa(tokenSeq)
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(client.GateSessionReceipt{
				SessionID:      sid,
				Token:          tok,
				RepoDir:        req.RepoDir,
				GateURL:        "https://203.0.113.77:9443",
				ExpiresAt:      "2026-12-22T01:00:00Z",
				TTLSeconds:     300,
				TaintWatermark: 1,
			})
		case r.URL.Path == "/v2/gate/sessions" && r.Method == http.MethodDelete:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			revokeReqs = append(revokeReqs, revokeRecord{
				method: r.Method,
				query:  r.URL.RawQuery,
				body:   strings.TrimSpace(string(body)),
			})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"revoked","revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	// Live run, exit 0: POST before child, child sees scoped proxy/base env, DELETE on exit.
	var out, errBuf bytes.Buffer
	err = run(context.Background(), []string{
		"wrap",
		"--session",
		"--remote", srvURL,
		"--ca-cert", caPath,
		"--token", "wrap-admin",
		"--repo", "/srv/repo",
		"--session-id", "wrap-live-0",
		"--session-ttl", "300",
		"--", shPath, "-c", `printf "%s|%s|%s|%s|%s|%s" "$HTTP_PROXY" "$HTTPS_PROXY" "$BOLE_GATE" "$BOLE_SESSION_ID" "$BOLE_BOX_ID" "$OPENAI_BASE_URL"`,
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --session err: %v (stderr: %s)", err, errBuf.String())
	}
	const tok1 = "eph_live_tok_1"
	wantOut := "https://bole:" + tok1 + "@203.0.113.77:9443|https://bole:" + tok1 + "@203.0.113.77:9443|" +
		"https://203.0.113.77:9443/box/" + tok1 + "|wrap-live-0|wrap-live-0|" +
		"https://203.0.113.77:9443/box/" + tok1 + "/https/api.openai.com/v1"
	if out.String() != wantOut {
		t.Fatalf("unexpected child env:\n got: %q\nwant: %q", out.String(), wantOut)
	}

	mu.Lock()
	if len(createReqs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 create call, got %d", len(createReqs))
	}
	gotCreate := createReqs[0]
	if gotCreate.RepoDir != "/srv/repo" || gotCreate.SessionID != "wrap-live-0" || gotCreate.TTLSeconds != 300 {
		mu.Unlock()
		t.Fatalf("unexpected create request: %+v", gotCreate)
	}
	if len(revokeReqs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 revoke call after exit 0, got %d", len(revokeReqs))
	}
	gotRevoke := revokeReqs[0]
	mu.Unlock()
	if gotRevoke.method != http.MethodDelete || gotRevoke.query != "" || gotRevoke.body != `{"token":"`+tok1+`"}` {
		t.Fatalf("unexpected revoke request: %+v", gotRevoke)
	}

	// Live run, non-zero child exit: DELETE must still run and exit code propagates.
	out.Reset()
	errBuf.Reset()
	err = run(context.Background(), []string{
		"wrap",
		"--session",
		"--remote", srvURL,
		"--ca-cert", caPath,
		"--token", "wrap-admin",
		"--session-id", "wrap-live-fail",
		"--", shPath, "-c", "exit 9",
	}, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 9 {
		t.Fatalf("expected exitCodeError(9), got %v", err)
	}
	mu.Lock()
	if len(revokeReqs) != 2 {
		mu.Unlock()
		t.Fatalf("expected revoke call after non-zero exit, got %d", len(revokeReqs))
	}
	gotRevoke2 := revokeReqs[1]
	mu.Unlock()
	if gotRevoke2.method != http.MethodDelete || gotRevoke2.query != "" || gotRevoke2.body != `{"token":"eph_live_tok_2"}` {
		t.Fatalf("unexpected second revoke request: %+v", gotRevoke2)
	}

	// Dry-run with --session: zero POST calls, token redacted everywhere (JSON).
	mu.Lock()
	createsBefore := len(createReqs)
	mu.Unlock()
	out.Reset()
	errBuf.Reset()
	err = run(context.Background(), []string{
		"wrap", "--session", "--session-id", "dry-sess",
		"--gate-url", "https://203.0.113.55:9443", "--dry-run", "--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --session --dry-run --json err: %v", err)
	}
	if strings.Contains(out.String(), previewSessionToken) {
		t.Fatal("dry-run JSON leaked preview session token")
	}
	var dryOut wrapDryRunOutput
	if err := json.Unmarshal(out.Bytes(), &dryOut); err != nil {
		t.Fatalf("decode dry-run json: %v", err)
	}
	if dryOut.GateURL != "https://203.0.113.55:9443/box/[REDACTED]" {
		t.Fatalf("unexpected dry-run GateURL: %q", dryOut.GateURL)
	}
	if dryOut.Injected["HTTP_PROXY"] != "https://bole:[REDACTED]@203.0.113.55:9443" ||
		dryOut.Injected["HTTPS_PROXY"] != "https://bole:[REDACTED]@203.0.113.55:9443" ||
		dryOut.Injected["http_proxy"] != "https://bole:[REDACTED]@203.0.113.55:9443" ||
		dryOut.Injected["https_proxy"] != "https://bole:[REDACTED]@203.0.113.55:9443" ||
		dryOut.Injected["BOLE_GATE"] != "https://203.0.113.55:9443/box/[REDACTED]" ||
		dryOut.Injected["ANTHROPIC_BASE_URL"] != "https://203.0.113.55:9443/box/[REDACTED]/https/api.anthropic.com" ||
		dryOut.Injected["OPENROUTER_BASE_URL"] != "https://203.0.113.55:9443/box/[REDACTED]/https/openrouter.ai/api/v1" {
		t.Fatalf("dry-run injected env not redacted: %+v", dryOut.Injected)
	}
	if dryOut.Injected["BOLE_SESSION_ID"] != "dry-sess" || dryOut.Injected["BOLE_BOX_ID"] != "dry-sess" {
		t.Fatalf("unexpected dry-run session IDs: %+v", dryOut.Injected)
	}
	if !strings.Contains(strings.Join(dryOut.Stripped, ","), "[REDACTED]_API_KEY") {
		t.Fatalf("dry-run Stripped did not redact preview token: %+v", dryOut.Stripped)
	}

	// Dry-run with --session-ttl only (implies --session), remote discovery via architecture, zero POST.
	out.Reset()
	errBuf.Reset()
	err = run(context.Background(), []string{
		"wrap", "--session-ttl", "60",
		"--remote", srvURL, "--ca-cert", caPath, "--token", "wrap-admin",
		"--dry-run", "--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --session-ttl --dry-run err: %v", err)
	}
	if strings.Contains(out.String(), previewSessionToken) {
		t.Fatal("dry-run (architecture discovery) leaked preview session token")
	}
	dryOut = wrapDryRunOutput{}
	if err := json.Unmarshal(out.Bytes(), &dryOut); err != nil {
		t.Fatalf("decode dry-run json: %v", err)
	}
	if dryOut.GateURL != "https://203.0.113.77:9443/box/[REDACTED]" || dryOut.Injected["BOLE_BOX_ID"] != "wrap-preview" {
		t.Fatalf("unexpected dry-run output: %+v", dryOut)
	}
	mu.Lock()
	if len(createReqs) != createsBefore {
		mu.Unlock()
		t.Fatalf("dry-run must not call POST /v2/gate/sessions (calls %d -> %d)", createsBefore, len(createReqs))
	}
	mu.Unlock()

	// Human dry-run with --session: token redacted, sorted injected lines.
	out.Reset()
	err = run(context.Background(), []string{
		"wrap", "--session", "--gate-url", "https://203.0.113.55:9443", "--dry-run",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("wrap --session --dry-run human err: %v", err)
	}
	if strings.Contains(out.String(), previewSessionToken) {
		t.Fatal("human dry-run leaked preview session token")
	}
	if !strings.Contains(out.String(), "Gate URL: https://203.0.113.55:9443/box/[REDACTED]") ||
		!strings.Contains(out.String(), "  BOLE_BOX_ID=wrap-preview") ||
		!strings.Contains(out.String(), "[REDACTED]_API_KEY") {
		t.Fatalf("unexpected human dry-run output:\n%s", out.String())
	}

	// Dry-run redacts the preview token echoed in cmdArgs for both JSON and text output.
	for _, extra := range [][]string{{"--json"}, nil} {
		out.Reset()
		errBuf.Reset()
		args := []string{
			"wrap", "--session", "--gate-url", "https://203.0.113.55:9443", "--dry-run",
		}
		args = append(args, extra...)
		args = append(args, "--", shPath, "-c", "echo "+previewSessionToken)
		if err := run(context.Background(), args, &out, &errBuf); err != nil {
			t.Fatalf("wrap --session --dry-run with cmdArgs (%v) err: %v", extra, err)
		}
		if strings.Contains(out.String(), previewSessionToken) {
			t.Fatalf("dry-run output (%v) leaked preview token via cmdArgs:\n%s", extra, out.String())
		}
	}

	// Invalid local args must fail before minting a live session on boled.
	mu.Lock()
	createsBefore = len(createReqs)
	mu.Unlock()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"policy", []string{"--policy", filepath.Join(t.TempDir(), "missing-policy.json")}},
		{"agent-token-file", []string{"--agent-token-file", filepath.Join(t.TempDir(), "missing-token")}},
		{"placeholder", []string{"--placeholder", "NO_EQUALS"}},
	} {
		out.Reset()
		errBuf.Reset()
		args := append([]string{
			"wrap", "--session", "--remote", srvURL, "--ca-cert", caPath, "--token", "wrap-admin",
		}, tc.args...)
		args = append(args, "--", shPath, "-c", "true")
		if err := run(context.Background(), args, &out, &errBuf); err == nil {
			t.Fatalf("expected invalid %s to fail closed", tc.name)
		}
		mu.Lock()
		if len(createReqs) != createsBefore {
			mu.Unlock()
			t.Fatalf("invalid %s must not mint a session (calls %d -> %d)", tc.name, createsBefore, len(createReqs))
		}
		mu.Unlock()
	}

	// --session without --remote fails closed.
	out.Reset()
	errBuf.Reset()
	if err := run(context.Background(), []string{
		"wrap", "--session", "--gate-url", "http://127.0.0.1:9443", "--", shPath, "-c", "true",
	}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--session requires --remote") {
		t.Fatalf("expected --session without --remote to fail closed, got %v", err)
	}

	// Invalid --session-ttl fails closed.
	for _, ttl := range []string{"-1", "90000"} {
		out.Reset()
		if err := run(context.Background(), []string{
			"wrap", "--session", "--session-ttl", ttl, "--gate-url", "http://127.0.0.1:9443", "--dry-run",
		}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "--session-ttl") {
			t.Fatalf("expected --session-ttl %s to fail closed, got %v", ttl, err)
		}
	}
}

func TestCLIObserveStageOutbox(t *testing.T) {
	const token = "op-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			_ = json.NewEncoder(w).Encode(client.ObserveResponse{
				ProvenanceSHA256: "prov-123",
				TaintWatermark:   1,
				Data:             "observed-data",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.DraftResponse{
				ID:        "act-10",
				Seq:       7,
				Connector: "email",
				Operation: "send",
				Target:    "team@example.com",
				Status:    "draft",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/outbox":
			_ = json.NewEncoder(w).Encode(client.OutboxResponse{
				RepoDir: "/srv/repo",
				Items: []client.OutboxItem{
					{ID: "act-10", Seq: 7, BoxID: "box-1", Connector: "email", Operation: "send", Target: "team@example.com", Status: "draft"},
				},
				Counts: client.OutboxCounts{Draft: 1},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/cancel":
			_ = json.NewEncoder(w).Encode(client.CancelResponse{Status: "cancelled", ActionID: "act-10"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/dispatch":
			var req client.DispatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.ActionID == "act-err" {
				_ = json.NewEncoder(w).Encode(client.CollapseResult{
					TxID:   "tx-err",
					Errors: map[string]string{"act-err": "smtp timeout"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(client.CollapseResult{
				TxID:        req.TxID,
				NewRevision: 3,
				NewBase:     "base-3",
				Receipts:    map[string]string{"act-10": "rcpt-10"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	base := []string{"--remote", srvURL, "--ca-cert", caPath, "--token", token}

	// observe
	var out, errBuf bytes.Buffer
	err := run(context.Background(), append([]string{"observe", "--repo", "/srv/repo", "--box", "box-1", "--connector", "ssh", "--target", "203.0.113.10", "--json"}, base...), &out, &errBuf)
	if err != nil {
		t.Fatalf("observe err: %v", err)
	}
	if !strings.Contains(out.String(), `"provenance_sha256": "prov-123"`) {
		t.Fatalf("unexpected observe output: %s", out.String())
	}

	// stage with --payload-file
	dir := t.TempDir()
	payloadFile := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payloadFile, []byte(`{"subject":"hello"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = run(context.Background(), append([]string{"stage", "--repo", "/srv/repo", "--box", "box-1", "--connector", "email", "--op", "send", "--target", "team@example.com", "--payload-file", payloadFile, "--json"}, base...), &out, &errBuf)
	if err != nil {
		t.Fatalf("stage err: %v", err)
	}
	if !strings.Contains(out.String(), `"id": "act-10"`) {
		t.Fatalf("unexpected stage output: %s", out.String())
	}

	// stage rejects invalid JSON and mutually exclusive payload flags
	if err := run(context.Background(), append([]string{"stage", "--repo", "/srv/repo", "--box", "box-1", "--connector", "email", "--op", "send", "--target", "team@example.com", "--payload", "{bad"}, base...), &out, &errBuf); err == nil {
		t.Fatal("expected invalid JSON payload to fail")
	}
	if err := run(context.Background(), append([]string{"stage", "--repo", "/srv/repo", "--box", "box-1", "--connector", "email", "--op", "send", "--target", "team@example.com", "--payload", "{}", "--payload-file", payloadFile}, base...), &out, &errBuf); err == nil {
		t.Fatal("expected mutually exclusive payload flags to fail")
	}

	// outbox list
	out.Reset()
	err = run(context.Background(), append([]string{"outbox", "list", "--repo", "/srv/repo", "--box", "box-1", "--status", "draft", "--json"}, base...), &out, &errBuf)
	if err != nil {
		t.Fatalf("outbox list err: %v", err)
	}
	if !strings.Contains(out.String(), `"draft": 1`) {
		t.Fatalf("unexpected outbox list output: %s", out.String())
	}

	// outbox cancel
	out.Reset()
	err = run(context.Background(), append([]string{"outbox", "cancel", "--repo", "/srv/repo", "--action", "act-10", "--json"}, base...), &out, &errBuf)
	if err != nil {
		t.Fatalf("outbox cancel err: %v", err)
	}
	if !strings.Contains(out.String(), `"status": "cancelled"`) {
		t.Fatalf("unexpected outbox cancel output: %s", out.String())
	}

	// outbox retry success
	out.Reset()
	err = run(context.Background(), append([]string{"outbox", "retry", "--repo", "/srv/repo", "--tx", "tx-1", "--json"}, base...), &out, &errBuf)
	if err != nil {
		t.Fatalf("outbox retry err: %v", err)
	}

	// outbox retry with Errors returns non-zero exitCodeError
	out.Reset()
	err = run(context.Background(), append([]string{"outbox", "retry", "--repo", "/srv/repo", "--action", "act-err", "--json"}, base...), &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) when dispatch has errors, got %v", err)
	}
}

func TestCLIApprovalsRingAndProxyStagedOutbox(t *testing.T) {
	const token = "cli-day3-token"
	now := time.Now().UTC().Truncate(time.Second)

	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/approvals":
			_ = json.NewEncoder(w).Encode([]client.ApprovalRequest{
				{
					ID:         "apr-9",
					SessionID:  "box-3",
					Method:     "POST",
					TargetHost: "api.example.com",
					TargetPath: "/v1/deploy",
					Reason:     "host approval required",
					CreatedAt:  now,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-9/approve":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-9", Allowed: true})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-9/deny":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-9", Allowed: false})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/outbox":
			_ = json.NewEncoder(w).Encode(client.OutboxResponse{
				RepoDir: "/srv/repo",
				Counts:  client.OutboxCounts{Draft: 1},
				Items: []client.OutboxItem{
					{ID: "act-1", Seq: 1, BoxID: "box-3", Connector: "git", Operation: "push", Target: "origin", Status: "draft"},
				},
				ProxyStaged: []client.ProxyStagedItem{
					{
						ID:            "px-7",
						BoxID:         "box-3",
						Driver:        "microvm",
						Method:        "POST",
						TargetHost:    "hooks.example.com",
						TargetPath:    "/notify",
						PayloadSHA256: "cafebabe",
						CreatedAt:     now,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	base := []string{"--remote", srvURL, "--ca-cert", caPath, "--token", token}

	// approvals list (human & json)
	var out, errBuf bytes.Buffer
	if err := run(context.Background(), append([]string{"approvals", "list"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("approvals list err: %v", err)
	}
	if !strings.Contains(out.String(), "id=apr-9") || !strings.Contains(out.String(), "api.example.com/v1/deploy") {
		t.Fatalf("unexpected approvals list output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), append([]string{"approvals", "list", "--json"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("approvals list --json err: %v", err)
	}
	if !strings.Contains(out.String(), `"id": "apr-9"`) {
		t.Fatalf("unexpected approvals list json:\n%s", out.String())
	}

	// approvals approve & deny
	out.Reset()
	if err := run(context.Background(), append([]string{"approvals", "approve", "apr-9", "--json"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("approvals approve err: %v", err)
	}
	if !strings.Contains(out.String(), `"allowed": true`) {
		t.Fatalf("unexpected approvals approve output:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), append([]string{"approvals", "deny", "apr-9"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("approvals deny err: %v", err)
	}
	if !strings.Contains(out.String(), "Denied: id=apr-9 allowed=false") {
		t.Fatalf("unexpected approvals deny output:\n%s", out.String())
	}

	// outbox list human output includes proxy_staged
	out.Reset()
	if err := run(context.Background(), append([]string{"outbox", "list", "--repo", "/srv/repo"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("outbox list err: %v", err)
	}
	if !strings.Contains(out.String(), "Proxy Staged (1):") || !strings.Contains(out.String(), "id=px-7 box=box-3 driver=microvm method=POST target=hooks.example.com/notify sha256=cafebabe") {
		t.Fatalf("expected proxy_staged in outbox list output:\n%s", out.String())
	}

	// ring rejects non-loopback --listen
	out.Reset()
	if err := run(context.Background(), append([]string{"ring", "--listen", "0.0.0.0:49991"}, base...), &out, &errBuf); err == nil {
		t.Fatal("expected ring with non-loopback --listen to fail")
	}

	// ring starts on loopback and shuts down cleanly on ctx cancel
	out.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, append([]string{"ring", "--listen", "127.0.0.1:0", "--repo", "/srv/repo"}, base...), &out, &errBuf); err != nil {
		t.Fatalf("ring on loopback with cancelled ctx err: %v", err)
	}
	if !strings.Contains(out.String(), "aion-guard Edge Ring Guard Console listening on http://127.0.0.1:0") {
		t.Fatalf("unexpected ring startup output: %q", out.String())
	}
}
