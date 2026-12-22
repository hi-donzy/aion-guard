package ringui_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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

func computeDiffDigest(base string, files []client.FileDiffView) string {
	type nf struct{ op, path, sha string }
	norm := make([]nf, 0, len(files))
	for _, f := range files {
		norm = append(norm, nf{op: f.Op, path: strings.ReplaceAll(f.Path, "\\", "/"), sha: f.SHA256})
	}
	sort.Slice(norm, func(i, j int) bool { return norm[i].path < norm[j].path })
	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", base)
	for _, f := range norm {
		fmt.Fprintf(h, "%s:%s:%s\n", f.op, f.path, f.sha)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestDiffAndDiscardAPIRoutes(t *testing.T) {
	diffFiles := []client.FileDiffView{
		{
			Path:      "README.md",
			Op:        "modify",
			SHA256:    "sha-readme",
			OldSize:   12,
			NewSize:   18,
			Additions: 2,
			Deletions: 1,
			Unified:   "@@ -1,2 +1,3 @@\n-old line\n+new line\n+extra line",
		},
		{
			Path:      "assets/logo.png",
			Op:        "add",
			SHA256:    "sha-logo",
			NewSize:   1024,
			Additions: 0,
			Deletions: 0,
			Binary:    true,
			Note:      "binary file",
		},
	}
	validDigest := computeDiffDigest("base-1", diffFiles)

	cli := startMockBoledTLS13(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-admin-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/diff":
			q := r.URL.Query()
			repoDir := q.Get("repoDir")
			if repoDir != "/srv/repo" && repoDir != "/srv/default-repo" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected repoDir: " + repoDir})
				return
			}
			switch q.Get("branch") {
			case "br-1":
				if got := q.Get("maxBytes"); got != "" && got != "4096" {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected maxBytes: " + got})
					return
				}
				_ = json.NewEncoder(w).Encode(client.DiffResponse{
					BranchID:       "br-1",
					Revision:       "r1",
					Base:           "base-1",
					DiffDigest:     validDigest,
					ProposalDigest: "prop-1",
					TotalFiles:     len(diffFiles),
					TotalAdditions: 2,
					TotalDeletions: 1,
					Files:          diffFiles,
				})
			case "br-tampered":
				_ = json.NewEncoder(w).Encode(client.DiffResponse{
					BranchID:   "br-tampered",
					Revision:   "r2",
					Base:       "base-1",
					DiffDigest: "0000000000000000000000000000000000000000000000000000000000000000",
					Files:      diffFiles,
				})
			case "br-mismatch":
				// Valid digest for the returned files, but bound to a different branch_id.
				_ = json.NewEncoder(w).Encode(client.DiffResponse{
					BranchID:   "other-branch",
					Revision:   "r3",
					Base:       "base-1",
					DiffDigest: validDigest,
					Files:      diffFiles,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "branch not found"})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			var req client.DiscardRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if req.RepoDir != "/srv/repo" && req.RepoDir != "/srv/default-repo" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected repo_dir: " + req.RepoDir})
				return
			}
			if req.BranchID != "br-1" && req.BranchID != "br-2" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "branch not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{Status: "discarded", BranchID: req.BranchID})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	srv, err := ringui.NewServer(cli, ringui.DefaultListenAddr, "/srv/default-repo")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	do := func(method, path, host, origin string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Host = host
		if method == http.MethodPost {
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// GET /api/diff success with explicit repoDir and maxBytes.
	rec := do(http.MethodGet, "/api/diff?branch=br-1&repoDir=/srv/repo&maxBytes=4096", "127.0.0.1:49991", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/diff status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`"branch_id":"br-1"`,
		`"diff_digest":"` + validDigest + `"`,
		`"path":"README.md"`,
		`"path":"assets/logo.png"`,
		`"binary":true`,
		`@@ -1,2 +1,3 @@`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /api/diff body missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "secret-admin-token") {
		t.Fatal("bearer token leaked in /api/diff response")
	}

	// Default repoDir is applied when omitted.
	rec = do(http.MethodGet, "/api/diff?branch=br-1", "127.0.0.1:49991", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/diff default repo status = %d: %s", rec.Code, rec.Body.String())
	}

	// Tampered digest fails closed with 502 Bad Gateway.
	rec = do(http.MethodGet, "/api/diff?branch=br-tampered", "127.0.0.1:49991", "", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tampered diff status = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "diff_digest verification failed") {
		t.Fatalf("tampered diff body = %s", rec.Body.String())
	}

	// Branch-id mismatch fails closed with 502 even when diff_digest is valid.
	rec = do(http.MethodGet, "/api/diff?branch=br-mismatch", "127.0.0.1:49991", "", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("branch mismatch diff status = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "branch_id mismatch") {
		t.Fatalf("branch mismatch diff body = %s", rec.Body.String())
	}

	// Missing branch -> 400.
	rec = do(http.MethodGet, "/api/diff", "127.0.0.1:49991", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing branch status = %d, want 400", rec.Code)
	}

	// Invalid maxBytes -> 400.
	for _, badMax := range []string{"-1", "abc"} {
		rec = do(http.MethodGet, "/api/diff?branch=br-1&maxBytes="+badMax, "127.0.0.1:49991", "", nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("maxBytes=%s status = %d, want 400", badMax, rec.Code)
		}
	}

	// Non-loopback Host rejected on /api/diff.
	rec = do(http.MethodGet, "/api/diff?branch=br-1", "evil.example.com:49991", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback host /api/diff status = %d, want 403", rec.Code)
	}

	// POST /api/discard success.
	rec = do(http.MethodPost, "/api/discard", "127.0.0.1:49991", "http://127.0.0.1:49991", client.DiscardRequest{
		RepoDir:  "/srv/repo",
		BranchID: "br-1",
		Reason:   "stale candidate",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/discard status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status":"discarded"`) || !strings.Contains(rec.Body.String(), `"branch_id":"br-1"`) {
		t.Fatalf("unexpected /api/discard body: %s", rec.Body.String())
	}

	// Default repoDir applied on discard when repo_dir is omitted.
	rec = do(http.MethodPost, "/api/discard", "127.0.0.1:49991", "http://127.0.0.1:49991", map[string]string{
		"branch_id": "br-2",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/discard default repo status = %d: %s", rec.Code, rec.Body.String())
	}

	// Missing branch_id -> 400.
	rec = do(http.MethodPost, "/api/discard", "127.0.0.1:49991", "http://127.0.0.1:49991", map[string]string{
		"repo_dir": "/srv/repo",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/discard missing branch_id status = %d, want 400", rec.Code)
	}

	// Cross-origin and missing-Origin POSTs rejected with 403.
	rec = do(http.MethodPost, "/api/discard", "127.0.0.1:49991", "http://evil.example.com", map[string]string{
		"branch_id": "br-1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin /api/discard status = %d, want 403", rec.Code)
	}
	rec = do(http.MethodPost, "/api/discard", "127.0.0.1:49991", "", map[string]string{
		"branch_id": "br-1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing-Origin /api/discard status = %d, want 403", rec.Code)
	}
}
