package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-guard/internal/client"
)

func findDoctorCheck(t *testing.T, report doctorReport, name string) doctorCheck {
	t.Helper()
	for _, c := range report.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("doctor check %q not found in %+v", name, report.Checks)
	return doctorCheck{}
}

func decodeDoctorReport(t *testing.T, raw string) doctorReport {
	t.Helper()
	var report doctorReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatalf("decode doctor JSON: %v\nraw: %s", err, raw)
	}
	return report
}

func startLocalTCPListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return "http://" + ln.Addr().String()
}

func TestCLIDoctorAdminPass(t *testing.T) {
	const adminToken = "doctor-admin-token-never-print"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{
				Status:         "ok",
				AuthRequired:   true,
				AuthorityKeyID: "akid-doctor",
			})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS:          "linux",
				Version:     "0.1.4",
				PairedRings: 1,
			})
		case "/v2/gate/connectors":
			if got := r.URL.Query().Get("repoDir"); got != "/srv/repo" {
				t.Fatalf("connectors repoDir = %q, want /srv/repo", got)
			}
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{
				RepoDir: "/srv/repo",
				Connectors: []client.ConnectorSummary{
					{
						Name:           "git",
						Source:         "policy",
						AllowedTargets: []string{"github.com/org/repo"},
						HasCredentials: true,
					},
					{
						Name:           "email",
						Source:         "policy",
						AllowedTargets: []string{"team@example.com", "ops@example.com"},
						HasCredentials: false,
					},
				},
			})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{
				{RingID: "ring-1", DeviceLabel: "Laptop", PublicKeyHex: "aa"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	gateURL := startLocalTCPListener(t)

	var out, errBuf bytes.Buffer
	err := run(context.Background(), []string{
		"doctor",
		"--remote", srvURL,
		"--ca-cert", caPath,
		"--token", adminToken,
		"--repo", "/srv/repo",
		"--gate-url", gateURL,
		"--timeout", "5s",
		"--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("doctor admin err: %v (stderr=%s)", err, errBuf.String())
	}
	if strings.Contains(out.String(), adminToken) || strings.Contains(errBuf.String(), adminToken) {
		t.Fatal("doctor output leaked bearer token")
	}

	report := decodeDoctorReport(t, out.String())
	if !report.OK || report.Failures != 0 {
		t.Fatalf("expected OK report, got %+v", report)
	}
	if c := findDoctorCheck(t, report, "tls_health"); c.Status != doctorStatusPass || !strings.Contains(c.Detail, "tls=1.3") || !strings.Contains(c.Detail, "akid-doctor") {
		t.Fatalf("unexpected tls_health check: %+v", c)
	}
	if c := findDoctorCheck(t, report, "auth_token"); c.Status != doctorStatusPass || !strings.Contains(c.Detail, "role=admin") {
		t.Fatalf("unexpected auth_token check: %+v", c)
	}
	if c := findDoctorCheck(t, report, "rings"); c.Status != doctorStatusPass || !strings.Contains(c.Detail, "ring-1") {
		t.Fatalf("unexpected rings check: %+v", c)
	}
	if c := findDoctorCheck(t, report, "gate_proxy"); c.Status != doctorStatusPass || !strings.Contains(c.Detail, "reachable") {
		t.Fatalf("unexpected gate_proxy check: %+v", c)
	}
	conn := findDoctorCheck(t, report, "connectors")
	if conn.Status != doctorStatusPass || !strings.Contains(conn.Detail, "git(credentials=true,allowed_targets=1)") || !strings.Contains(conn.Detail, "email(credentials=false,allowed_targets=2)") {
		t.Fatalf("unexpected connectors check: %+v", conn)
	}

	// Human output renders the same checks.
	out.Reset()
	if err := run(context.Background(), []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken, "--repo", "/srv/repo", "--gate-url", gateURL,
	}, &out, &errBuf); err != nil {
		t.Fatalf("doctor human err: %v", err)
	}
	if !strings.Contains(out.String(), "[PASS] tls_health:") || !strings.Contains(out.String(), "Result: OK") {
		t.Fatalf("unexpected doctor human output:\n%s", out.String())
	}
}

func TestCLIDoctorAgentTokenClassification(t *testing.T) {
	const agentToken = "doctor-agent-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+agentToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.1.4"})
		case "/v2/gate/connectors":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "admin token required"})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	var out, errBuf bytes.Buffer
	err := run(context.Background(), []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", agentToken, "--json",
	}, &out, &errBuf)
	if err != nil {
		t.Fatalf("doctor agent token should exit 0 (WARN/INFO only), got %v", err)
	}
	report := decodeDoctorReport(t, out.String())
	if !report.OK || report.Failures != 0 {
		t.Fatalf("expected OK report for agent token, got %+v", report)
	}
	auth := findDoctorCheck(t, report, "auth_token")
	if auth.Status != doctorStatusPass || !strings.Contains(auth.Detail, "role=agent") || !strings.Contains(auth.Detail, "AgentToken") {
		t.Fatalf("unexpected agent auth_token check: %+v", auth)
	}
	conn := findDoctorCheck(t, report, "connectors")
	if conn.Status != doctorStatusInfo || conn.Detail != "admin token required to inspect host connectors" {
		t.Fatalf("unexpected agent connectors check: %+v", conn)
	}
	rings := findDoctorCheck(t, report, "rings")
	if rings.Status != doctorStatusWarn {
		t.Fatalf("expected WARN for 0 rings, got %+v", rings)
	}
	gate := findDoctorCheck(t, report, "gate_proxy")
	if gate.Status != doctorStatusWarn {
		t.Fatalf("expected WARN for unset gate URL, got %+v", gate)
	}
}

func TestCLIDoctorUnreachableGateProxy(t *testing.T) {
	const adminToken = "doctor-gate-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.1.4"})
		case "/v2/gate/connectors":
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{Connectors: []client.ConnectorSummary{}})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	// Reserve a loopback port, then close it so dialing is guaranteed to fail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	var out, errBuf bytes.Buffer
	err = run(context.Background(), []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken,
		"--gate-url", "http://" + deadAddr, "--json",
	}, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1), got %v", err)
	}
	report := decodeDoctorReport(t, out.String())
	if report.OK || report.Failures != 1 {
		t.Fatalf("expected exactly 1 failure, got %+v", report)
	}
	gate := findDoctorCheck(t, report, "gate_proxy")
	if gate.Status != doctorStatusFail || !strings.Contains(gate.Detail, "unreachable") {
		t.Fatalf("unexpected gate_proxy check: %+v", gate)
	}

	// Invalid non-loopback plaintext gate URL also fails closed.
	out.Reset()
	err = run(context.Background(), []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken,
		"--gate-url", "http://203.0.113.10:9443", "--json",
	}, &out, &errBuf)
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) for invalid gate URL, got %v", err)
	}
	report = decodeDoctorReport(t, out.String())
	if gate := findDoctorCheck(t, report, "gate_proxy"); gate.Status != doctorStatusFail || !strings.Contains(gate.Detail, "invalid gate URL") {
		t.Fatalf("unexpected invalid gate check: %+v", gate)
	}
}

func TestCLIDoctorUnauthorizedTokenFail(t *testing.T) {
	const wrongToken = "doctor-wrong-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		}
	}))

	var out, errBuf bytes.Buffer
	err := run(context.Background(), []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", wrongToken, "--json",
	}, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) for 401 token, got %v", err)
	}
	report := decodeDoctorReport(t, out.String())
	if report.OK || report.Failures == 0 {
		t.Fatalf("expected failed report, got %+v", report)
	}
	auth := findDoctorCheck(t, report, "auth_token")
	if auth.Status != doctorStatusFail || !strings.Contains(auth.Detail, "401") || !strings.Contains(auth.Detail, "unauthorized") {
		t.Fatalf("unexpected auth_token check: %+v", auth)
	}
	if strings.Contains(out.String(), wrongToken) || strings.Contains(errBuf.String(), wrongToken) {
		t.Fatal("doctor output leaked bearer token")
	}
}

func TestCLIDoctorRedactsCredentialURLs(t *testing.T) {
	const (
		remoteSecret = "supersecret"
		remoteToken  = "leakme"
		gateToken    = "leakgate"
	)
	assertNoLeak := func(t *testing.T, output string) {
		t.Helper()
		for _, secret := range []string{remoteSecret, remoteToken, gateToken} {
			if strings.Contains(output, secret) {
				t.Fatalf("doctor output leaked %q:\n%s", secret, output)
			}
		}
	}

	// Client init failure path: credential-bearing remote must be redacted in both JSON and text.
	rawRemote := "https://user:" + remoteSecret + "@127.0.0.1:49983?token=" + remoteToken
	rawGate := "http://127.0.0.1:18080/proxy?key=" + gateToken
	for _, jsonMode := range []bool{true, false} {
		args := []string{"doctor", "--remote", rawRemote, "--gate-url", rawGate}
		if jsonMode {
			args = append(args, "--json")
		}
		var out, errBuf bytes.Buffer
		err := run(context.Background(), args, &out, &errBuf)
		var exitErr exitCodeError
		if !errors.As(err, &exitErr) || exitErr.code != 1 {
			t.Fatalf("expected exitCodeError(1), got %v", err)
		}
		combined := out.String() + errBuf.String()
		assertNoLeak(t, combined)
		if jsonMode {
			report := decodeDoctorReport(t, out.String())
			if report.Remote != "https://127.0.0.1:49983" {
				t.Fatalf("report.Remote = %q, want redacted https://127.0.0.1:49983", report.Remote)
			}
		}
	}

	// Success path: gate proxy success detail must redact query tokens.
	const adminToken = "doctor-redact-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.1.4"})
		case "/v2/gate/connectors":
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{Connectors: []client.ConnectorSummary{}})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	gateURL := startLocalTCPListener(t) + "/proxy?key=" + gateToken

	for _, jsonMode := range []bool{true, false} {
		args := []string{
			"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken,
			"--gate-url", gateURL,
		}
		if jsonMode {
			args = append(args, "--json")
		}
		var out, errBuf bytes.Buffer
		if err := run(context.Background(), args, &out, &errBuf); err != nil {
			t.Fatalf("doctor gate redaction err: %v (stderr=%s)", err, errBuf.String())
		}
		combined := out.String() + errBuf.String()
		assertNoLeak(t, combined)
		if !strings.Contains(combined, "/proxy") {
			t.Fatalf("expected redacted gate path in output:\n%s", combined)
		}
		if jsonMode {
			report := decodeDoctorReport(t, out.String())
			gate := findDoctorCheck(t, report, "gate_proxy")
			if gate.Status != doctorStatusPass || !strings.Contains(gate.Detail, "/proxy") {
				t.Fatalf("unexpected gate_proxy check: %+v", gate)
			}
		}
	}

	// Reachable-path client error: URL embedded in transport error must also be redacted.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	credRemote := "https://user:" + remoteSecret + "@" + deadAddr + "?token=" + remoteToken
	var out, errBuf bytes.Buffer
	err = run(context.Background(), []string{
		"doctor", "--remote", credRemote, "--ca-cert", caPath, "--token", adminToken,
		"--gate-url", startLocalTCPListener(t), "--timeout", "500ms", "--json",
	}, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) for unreachable cred remote, got %v", err)
	}
	assertNoLeak(t, out.String()+errBuf.String())
	report := decodeDoctorReport(t, out.String())
	if report.Remote != "https://"+deadAddr {
		t.Fatalf("report.Remote = %q, want https://%s", report.Remote, deadAddr)
	}
}

func TestSanitizeDoctorTextApostropheInURL(t *testing.T) {
	cases := []string{
		`dial failed for https://127.0.0.1:49983/health?key=abc'secret`,
		`dial failed for "https://127.0.0.1:49983/?key=abc'secret"`,
	}
	for _, input := range cases {
		got := sanitizeDoctorText(input)
		for _, leak := range []string{"secret", "abc"} {
			if strings.Contains(got, leak) {
				t.Fatalf("sanitizeDoctorText(%q) leaked %q: %q", input, leak, got)
			}
		}
		if !strings.Contains(got, "https://127.0.0.1:49983") {
			t.Fatalf("sanitizeDoctorText(%q) lost redacted host: %q", input, got)
		}
	}
}

func TestCLIDoctorPolicyEnvGitHubWebhook(t *testing.T) {
	const (
		ghVal     = "sentinel-gh-token-never-print-111"
		secretVal = "sentinel-webhook-secret-never-print-222"
		authVal   = "sentinel-webhook-auth-never-print-333"
	)
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy-github-webhook.json")
	if err := os.WriteFile(policyPath, []byte(`{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.anthropic.com"],
		"secrets": [],
		"connectors": {
			"github": {
				"allowed_repos": ["acme/widgets"],
				"token": "${GITHUB_TOKEN}"
			},
			"webhook": {
				"allowed_url_prefixes": ["https://hooks.example.com/v1/"],
				"allowed_methods": ["POST"],
				"secret": "${WEBHOOK_SECRET}",
				"auth_header": "X-Webhook-Token",
				"auth_token": "env:WEBHOOK_AUTH"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing variable is reported by name only, never by value.
	missingCheck := checkPolicyEnv(policyPath, func(name string) (string, bool) {
		switch name {
		case "GITHUB_TOKEN":
			return ghVal, true
		case "WEBHOOK_SECRET":
			return secretVal, true
		default:
			return "", false
		}
	})
	if missingCheck.Status != doctorStatusFail || !strings.Contains(missingCheck.Detail, "WEBHOOK_AUTH") {
		t.Fatalf("expected missing WEBHOOK_AUTH failure, got %+v", missingCheck)
	}
	if strings.Contains(missingCheck.Detail, "GITHUB_TOKEN") || strings.Contains(missingCheck.Detail, "WEBHOOK_SECRET") {
		t.Fatalf("missing check should list only missing variables: %+v", missingCheck)
	}
	for _, secret := range []string{ghVal, secretVal, authVal} {
		if strings.Contains(missingCheck.Detail, secret) {
			t.Fatalf("policy_env detail leaked secret %q: %+v", secret, missingCheck)
		}
	}

	// All three references present -> pass without echoing values.
	passCheck := checkPolicyEnv(policyPath, func(name string) (string, bool) {
		switch name {
		case "GITHUB_TOKEN":
			return ghVal, true
		case "WEBHOOK_SECRET":
			return secretVal, true
		case "WEBHOOK_AUTH":
			return authVal, true
		default:
			return "", false
		}
	})
	if passCheck.Status != doctorStatusPass || !strings.Contains(passCheck.Detail, "3 referenced") {
		t.Fatalf("expected policy_env pass with 3 refs, got %+v", passCheck)
	}
	for _, secret := range []string{ghVal, secretVal, authVal} {
		if strings.Contains(passCheck.Detail, secret) {
			t.Fatalf("policy_env pass detail leaked secret %q: %+v", secret, passCheck)
		}
	}

	// Full doctor CLI path with real environment variables set/unset.
	t.Setenv("GITHUB_TOKEN", ghVal)
	t.Setenv("WEBHOOK_SECRET", secretVal)
	t.Setenv("WEBHOOK_AUTH", authVal)
	if err := os.Unsetenv("WEBHOOK_AUTH"); err != nil {
		t.Fatal(err)
	}

	const adminToken = "doctor-gh-wh-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.1.4"})
		case "/v2/gate/connectors":
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	gateURL := startLocalTCPListener(t)
	baseArgs := []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken,
		"--gate-url", gateURL, "--policy", policyPath, "--json",
	}

	var out, errBuf bytes.Buffer
	err := run(context.Background(), baseArgs, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) for missing WEBHOOK_AUTH, got %v", err)
	}
	combined := out.String() + errBuf.String()
	for _, secret := range []string{ghVal, secretVal, authVal} {
		if strings.Contains(combined, secret) {
			t.Fatalf("doctor output leaked secret %q", secret)
		}
	}
	report := decodeDoctorReport(t, out.String())
	pol := findDoctorCheck(t, report, "policy_env")
	if pol.Status != doctorStatusFail || !strings.Contains(pol.Detail, "WEBHOOK_AUTH") {
		t.Fatalf("unexpected policy_env check: %+v", pol)
	}

	t.Setenv("WEBHOOK_AUTH", authVal)
	out.Reset()
	errBuf.Reset()
	if err := run(context.Background(), baseArgs, &out, &errBuf); err != nil {
		t.Fatalf("doctor with all github/webhook env vars set err: %v", err)
	}
	combined = out.String() + errBuf.String()
	for _, secret := range []string{ghVal, secretVal, authVal} {
		if strings.Contains(combined, secret) {
			t.Fatalf("doctor output leaked secret %q", secret)
		}
	}
	report = decodeDoctorReport(t, out.String())
	pol = findDoctorCheck(t, report, "policy_env")
	if pol.Status != doctorStatusPass || !strings.Contains(pol.Detail, "3 referenced") {
		t.Fatalf("unexpected policy_env pass check: %+v", pol)
	}
}

func TestCLIDoctorPolicyEnv(t *testing.T) {
	const (
		presentName = "AION_DOCTOR_PRESENT_VAR"
		gitName     = "AION_DOCTOR_GIT_VAR"
		missingName = "AION_DOCTOR_MISSING_VAR"
		presentVal  = "sentinel-present-secret-value-123"
		gitVal      = "sentinel-git-secret-value-456"
		missingVal  = "sentinel-missing-secret-value-789"
	)

	t.Setenv(presentName, presentVal)
	t.Setenv(gitName, gitVal)
	t.Setenv(missingName, "")
	if err := os.Unsetenv(missingName); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.openai.com"],
		"secrets": [{
			"header": "Authorization",
			"placeholder": "Bearer PHANTOM_OPENAI",
			"realValue": "Bearer ${`+presentName+`}",
			"allowedHosts": ["api.openai.com"]
		}],
		"connectors": {
			"git": {
				"allowed_remotes": ["github.com/org/repo"],
				"token": "env:`+gitName+`"
			},
			"email": {
				"smtp_host": "smtp.example.com",
				"smtp_port": 587,
				"from": "bot@example.com",
				"allowed_recipients": ["team@example.com"],
				"password": "${`+missingName+`}"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	const adminToken = "doctor-policy-token"
	srvURL, caPath, _ := startTestBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", Version: "0.1.4"})
		case "/v2/gate/connectors":
			_ = json.NewEncoder(w).Encode(client.ConnectorsResponse{})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	gateURL := startLocalTCPListener(t)

	baseArgs := []string{
		"doctor", "--remote", srvURL, "--ca-cert", caPath, "--token", adminToken,
		"--gate-url", gateURL, "--policy", policyPath, "--json",
	}

	// Missing variable fails with only the variable name, never any secret value.
	var out, errBuf bytes.Buffer
	err := run(context.Background(), baseArgs, &out, &errBuf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) for missing env var, got %v", err)
	}
	combined := out.String() + errBuf.String()
	for _, secret := range []string{presentVal, gitVal, missingVal} {
		if strings.Contains(combined, secret) {
			t.Fatalf("doctor leaked secret value %q", secret)
		}
	}
	report := decodeDoctorReport(t, out.String())
	pol := findDoctorCheck(t, report, "policy_env")
	if pol.Status != doctorStatusFail || !strings.Contains(pol.Detail, missingName) {
		t.Fatalf("unexpected policy_env check: %+v", pol)
	}
	if strings.Contains(pol.Detail, presentName) || strings.Contains(pol.Detail, gitName) {
		t.Fatalf("policy_env detail should list only missing variables: %+v", pol)
	}

	// Setting the missing variable passes and still never prints values.
	t.Setenv(missingName, missingVal)
	out.Reset()
	errBuf.Reset()
	if err := run(context.Background(), baseArgs, &out, &errBuf); err != nil {
		t.Fatalf("doctor with all policy env vars set err: %v", err)
	}
	combined = out.String() + errBuf.String()
	for _, secret := range []string{presentVal, gitVal, missingVal} {
		if strings.Contains(combined, secret) {
			t.Fatalf("doctor leaked secret value %q", secret)
		}
	}
	report = decodeDoctorReport(t, out.String())
	pol = findDoctorCheck(t, report, "policy_env")
	if pol.Status != doctorStatusPass || !strings.Contains(pol.Detail, "3 referenced") {
		t.Fatalf("unexpected policy_env pass check: %+v", pol)
	}

	// Injected lookup function is used by checkPolicyEnv (testability without real env).
	fakeLookup := func(name string) (string, bool) {
		switch name {
		case presentName, gitName, missingName:
			return "injected", true
		default:
			return "", false
		}
	}
	if check := checkPolicyEnv(policyPath, fakeLookup); check.Status != doctorStatusPass {
		t.Fatalf("injected lookup should pass, got %+v", check)
	}
	if check := checkPolicyEnv(policyPath, func(string) (string, bool) { return "", false }); check.Status != doctorStatusFail || !strings.Contains(check.Detail, missingName) {
		t.Fatalf("injected missing lookup should fail, got %+v", check)
	}

	// Invalid policy fails closed.
	badPath := filepath.Join(dir, "bad-policy.json")
	if err := os.WriteFile(badPath, []byte(`{"allowHosts":[],"bogus":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	check := checkPolicyEnv(badPath, func(string) (string, bool) { return "x", true })
	if check.Status != doctorStatusFail {
		t.Fatalf("expected invalid policy to fail, got %+v", check)
	}
}
