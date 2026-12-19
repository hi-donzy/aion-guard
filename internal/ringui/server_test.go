package ringui_test

import (
	"bytes"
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
	"strings"
	"testing"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/ringui"
)

func startMockBoledTLS13(t *testing.T, handler http.Handler) *client.Client {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-boled-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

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

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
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

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "secret-admin-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

func TestValidateLoopbackListen(t *testing.T) {
	for _, valid := range []string{"127.0.0.1:49991", "[::1]:49991", "localhost:49991"} {
		if err := ringui.ValidateLoopbackListen(valid); err != nil {
			t.Fatalf("expected valid loopback %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "   ", "127.0.0.1", ":49991", "0.0.0.0:49991", "192.0.2.1:49991", "[::]:49991"} {
		if err := ringui.ValidateLoopbackListen(invalid); err == nil {
			t.Fatalf("expected invalid listen addr %q to be rejected", invalid)
		}
	}
}

func TestSecurityMiddlewareAndHeaders(t *testing.T) {
	cli := startMockBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]client.ApprovalRequest{})
	}))
	srv, err := ringui.NewServer(cli, ringui.DefaultListenAddr, "/srv/repo")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Static root serves HTML with strict CSP.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "127.0.0.1:49991"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}

	// Non-loopback Host header rejected with 403.
	reqBadHost := httptest.NewRequest(http.MethodGet, "/api/approvals", nil)
	reqBadHost.Host = "evil.example.com:49991"
	recBadHost := httptest.NewRecorder()
	h.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", recBadHost.Code)
	}

	// Missing Origin on POST /api/* rejected with 403.
	reqNoOrigin := httptest.NewRequest(http.MethodPost, "/api/approvals/apr-1/approve", nil)
	reqNoOrigin.Host = "127.0.0.1:49991"
	recNoOrigin := httptest.NewRecorder()
	h.ServeHTTP(recNoOrigin, reqNoOrigin)
	if recNoOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing Origin on POST, got %d", recNoOrigin.Code)
	}

	// Mismatched Origin on POST /api/* rejected with 403.
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "/api/approvals/apr-1/approve", nil)
	reqBadOrigin.Host = "127.0.0.1:49991"
	reqBadOrigin.Header.Set("Origin", "http://evil.example.com")
	recBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin on POST, got %d", recBadOrigin.Code)
	}

	// /api/* sets Cache-Control: no-store.
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/approvals", nil)
	reqAPI.Host = "127.0.0.1:49991"
	recAPI := httptest.NewRecorder()
	h.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK || recAPI.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/approvals status=%d cache=%q", recAPI.Code, recAPI.Header().Get("Cache-Control"))
	}
}

func TestEndToEndAPIRoutes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cli := startMockBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-admin-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok", AuthRequired: true})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{OS: "linux", JudgeMode: "human"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{{RingID: "ring-1", DeviceLabel: "Laptop", PublicKeyHex: "aa"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/rings":
			var id client.RingIdentity
			_ = json.NewDecoder(r.Body).Decode(&id)
			_ = json.NewEncoder(w).Encode(client.EnrollRingResponse{Enrolled: id})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/connectors":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "admin required"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/events":
			_ = json.NewEncoder(w).Encode(client.GateEventsResponse{
				Events:  []client.GateEvent{{Seq: 4, BoxID: "b1", Method: "POST", Host: "api.example.com", Decision: "ALLOW"}},
				NextSeq: 5,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/approvals":
			_ = json.NewEncoder(w).Encode([]client.ApprovalRequest{{ID: "apr-1", Method: "GET", TargetHost: "example.com", CreatedAt: now}})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-1/approve":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-1", Allowed: true})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-1/deny":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-1", Allowed: false})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/outbox":
			_ = json.NewEncoder(w).Encode(client.OutboxResponse{
				RepoDir: r.URL.Query().Get("repoDir"),
				Items:   []client.OutboxItem{{ID: "act-1", Connector: "git", Operation: "push", Target: "origin", Status: "draft"}},
				ProxyStaged: []client.ProxyStagedItem{
					{ID: "px-1", BoxID: "b1", Driver: "microvm", Method: "PUT", TargetHost: "s3.example.com", TargetPath: "/obj", PayloadSHA256: "abc", CreatedAt: now},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/cancel":
			_ = json.NewEncoder(w).Encode(client.CancelResponse{Status: "cancelled", ActionID: "act-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/dispatch":
			_ = json.NewEncoder(w).Encode(client.CollapseResult{TxID: "tx-1", NewRevision: 8, NewBase: "base-8"})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			_ = json.NewEncoder(w).Encode(client.PendingResponse{
				Revision: "r7",
				Base:     "base-7",
				Candidates: []client.CandidateSummary{
					{
						BranchID: "br-1",
						GoalID:   "g-1",
						Proof: client.JudgeProof{
							GoalID:          "g-1",
							GoalDigest:      "0123456789abcdef0123456789abcdef",
							RuleSuiteDigest: "fedcba9876543210fedcba9876543210",
							EvidenceDigest:  "aaaaaaaaaaaaaaaa1111111111111111",
						},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/collapse":
			_ = json.NewEncoder(w).Encode(client.CollapseResult{TxID: "tx-2", NewRevision: 8, NewBase: "base-8"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	srv, err := ringui.NewServer(cli, ringui.DefaultListenAddr, "/srv/default-repo")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Host = "127.0.0.1:49991"
		if method == http.MethodPost {
			req.Header.Set("Origin", "http://127.0.0.1:49991")
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s -> status %d: %s", method, path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "secret-admin-token") {
			t.Fatalf("bearer token leaked in response for %s %s", method, path)
		}
		return rec
	}

	// /api/status
	rec := doReq(http.MethodGet, "/api/status", nil)
	if !strings.Contains(rec.Body.String(), `"connectors_status":"admin_required"`) || !strings.Contains(rec.Body.String(), `"default_repo_dir":"/srv/default-repo"`) {
		t.Fatalf("unexpected /api/status body: %s", rec.Body.String())
	}

	// /api/rings GET & POST
	doReq(http.MethodGet, "/api/rings", nil)
	rec = doReq(http.MethodPost, "/api/rings", client.RingIdentity{RingID: "ring-new", DeviceLabel: "Browser", PublicKeyHex: "bb"})
	if !strings.Contains(rec.Body.String(), `"ring-new"`) {
		t.Fatalf("unexpected /api/rings POST: %s", rec.Body.String())
	}

	// /api/events
	rec = doReq(http.MethodGet, "/api/events?limit=10&since_seq=3&box_id=b1", nil)
	if !strings.Contains(rec.Body.String(), `"next_seq":5`) {
		t.Fatalf("unexpected /api/events: %s", rec.Body.String())
	}

	// /api/approvals & approve/deny
	doReq(http.MethodGet, "/api/approvals", nil)
	rec = doReq(http.MethodPost, "/api/approvals/apr-1/approve", nil)
	if !strings.Contains(rec.Body.String(), `"allowed":true`) {
		t.Fatalf("unexpected approve: %s", rec.Body.String())
	}
	rec = doReq(http.MethodPost, "/api/approvals/apr-1/deny", nil)
	if !strings.Contains(rec.Body.String(), `"allowed":false`) {
		t.Fatalf("unexpected deny: %s", rec.Body.String())
	}

	// Invalid approval ID returns 400 Bad Request.
	reqBadID := httptest.NewRequest(http.MethodPost, "/api/approvals/a..b/approve", nil)
	reqBadID.Host = "127.0.0.1:49991"
	reqBadID.Header.Set("Origin", "http://127.0.0.1:49991")
	recBadID := httptest.NewRecorder()
	h.ServeHTTP(recBadID, reqBadID)
	if recBadID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid approval ID, got %d: %s", recBadID.Code, recBadID.Body.String())
	}

	// /api/outbox, cancel, dispatch
	rec = doReq(http.MethodGet, "/api/outbox", nil)
	if !strings.Contains(rec.Body.String(), `"repo_dir":"/srv/default-repo"`) || !strings.Contains(rec.Body.String(), `"px-1"`) {
		t.Fatalf("unexpected /api/outbox: %s", rec.Body.String())
	}
	doReq(http.MethodPost, "/api/outbox/cancel", map[string]string{"action_id": "act-1"})
	doReq(http.MethodPost, "/api/outbox/dispatch", map[string]string{"tx_id": "tx-1"})

	// /api/pending & /api/collapse
	rec = doReq(http.MethodGet, "/api/pending", nil)
	body := rec.Body.String()
	for _, want := range []string{
		`"br-1"`,
		`"goal_id":"g-1"`,
		`"goal_digest":"0123456789abcdef0123456789abcdef"`,
		`"rule_suite_digest":"fedcba9876543210fedcba9876543210"`,
		`"evidence_digest":"aaaaaaaaaaaaaaaa1111111111111111"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("unexpected /api/pending missing %s: %s", want, body)
		}
	}
	rec = doReq(http.MethodPost, "/api/collapse", client.CollapseRequest{
		BranchID: "br-1",
		Seal: client.RingSeal{
			RingID:        "ring-1",
			Revision:      "r7",
			PolicyVersion: "policy-v3.1",
			ExpiresAt:     now.Add(5 * time.Minute).Format(time.RFC3339),
			SealedAt:      now.Format(time.RFC3339),
		},
	})
	if !strings.Contains(rec.Body.String(), `"tx-2"`) {
		t.Fatalf("unexpected /api/collapse: %s", rec.Body.String())
	}
}
