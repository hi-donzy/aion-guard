package client_test

import (
	"context"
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
	"errors"
	"fmt"
	"io"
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
)

func generateTestCAAndServerCert(t *testing.T) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-bole-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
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
		t.Fatalf("create server cert: %v", err)
	}
	serverCert = tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}
	return caPEM, serverCert
}

func TestTLS13ExclusiveCAPinning(t *testing.T) {
	ca1PEM, srvCert1 := generateTestCAAndServerCert(t)
	ca2PEM, _ := generateTestCAAndServerCert(t)

	dir := t.TempDir()
	ca1Path := filepath.Join(dir, "ca1.pem")
	ca2Path := filepath.Join(dir, "ca2.pem")
	badPEMPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(ca1Path, ca1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca2Path, ca2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPEMPath, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	var observedTLSVersion uint16
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			observedTLSVersion = r.TLS.Version
		}
		_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok"})
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert1},
	}
	srv.StartTLS()
	defer srv.Close()

	// Matching CA succeeds with TLS 1.3.
	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: ca1Path,
	})
	if err != nil {
		t.Fatalf("client.New matching CA: %v", err)
	}
	h, err := cli.Health(context.Background())
	if err != nil {
		t.Fatalf("Health with matching CA failed: %v", err)
	}
	if h.Status != "ok" {
		t.Fatalf("expected status ok, got %q", h.Status)
	}
	if observedTLSVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 (%#x), got %#x", tls.VersionTLS13, observedTLSVersion)
	}

	// Wrong CA fails closed.
	cliWrong, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: ca2Path,
	})
	if err != nil {
		t.Fatalf("client.New wrong CA: %v", err)
	}
	if _, err := cliWrong.Health(context.Background()); err == nil {
		t.Fatal("expected TLS handshake failure with wrong CA cert, got nil")
	}

	// Missing CA for https:// fails closed.
	if _, err := client.New(client.Config{Remote: srv.URL}); err == nil {
		t.Fatal("expected error when https:// has no CACertPath")
	}

	// Invalid PEM fails closed.
	if _, err := client.New(client.Config{Remote: srv.URL, CACertPath: badPEMPath}); err == nil {
		t.Fatal("expected error for invalid PEM CA file")
	}
}

func TestPlaintextLoopbackPolicy(t *testing.T) {
	if _, err := client.New(client.Config{Remote: "http://203.0.113.10:8080"}); err == nil {
		t.Fatal("expected non-loopback http:// to be rejected")
	}
	if _, err := client.New(client.Config{Remote: "ftp://127.0.0.1:21"}); err == nil {
		t.Fatal("expected unsupported scheme to be rejected")
	}
	cli, err := client.New(client.Config{Remote: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatalf("expected loopback http:// to succeed, got: %v", err)
	}
	if cli.BaseURL() != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected BaseURL: %q", cli.BaseURL())
	}
}

func TestTokenAndTokenFileAuth(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenPath, []byte("agent-tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyTokenPath := filepath.Join(dir, "empty-token")
	if err := os.WriteFile(emptyTokenPath, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok"})
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	// Direct AdminToken.
	cliDirect, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "admin-tok-xyz",
	})
	if err != nil {
		t.Fatalf("client.New direct token: %v", err)
	}
	if _, err := cliDirect.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer admin-tok-xyz" {
		t.Fatalf("expected Bearer admin-tok-xyz, got %q", gotAuth)
	}

	// TokenFile (AgentToken).
	cliFile, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		TokenFile:  tokenPath,
	})
	if err != nil {
		t.Fatalf("client.New token file: %v", err)
	}
	if _, err := cliFile.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer agent-tok-123" {
		t.Fatalf("expected Bearer agent-tok-123, got %q", gotAuth)
	}

	// Empty token file fails closed.
	if _, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		TokenFile:  emptyTokenPath,
	}); err == nil {
		t.Fatal("expected empty token file to fail")
	}
}

func TestEndpointsAndGateEventsQuery(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-admin-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{
				Status:             "ok",
				AuthRequired:       true,
				AuthorityKeyID:     "akid-1",
				SignatureAlgorithm: "Ed25519+ML-DSA-65",
			})
		case "/v2/architecture":
			_ = json.NewEncoder(w).Encode(client.ArchitectureResponse{
				OS:             "linux",
				Version:        "0.2.0",
				Drivers:        []string{"microvm", "container"},
				MicroVMReady:   true,
				ContainerReady: true,
				JudgeMode:      "human",
				PairedRings:    1,
				GateURL:        "https://127.0.0.1:9443",
			})
		case "/v2/rings":
			_ = json.NewEncoder(w).Encode([]client.RingIdentity{
				{RingID: "ring-1", DeviceLabel: "MacBook", PublicKeyHex: "abcd"},
			})
		case "/approvals":
			_ = json.NewEncoder(w).Encode([]client.ApprovalRequest{
				{
					ID:         "apr-1",
					SessionID:  "box-1",
					Method:     "GET",
					TargetHost: "example.com",
					TargetPath: "/data",
					Reason:     "host not in allowlist",
					CreatedAt:  now,
				},
			})
		case "/v2/gate/events":
			q := r.URL.Query()
			if q.Get("limit") != "25" || q.Get("since_seq") != "10" || q.Get("box_id") != "box-42" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unexpected query: " + r.URL.RawQuery})
				return
			}
			_ = json.NewEncoder(w).Encode(client.GateEventsResponse{
				Events: []client.GateEvent{
					{
						Seq:        11,
						Timestamp:  "2026-12-16T00:00:00Z",
						BoxID:      "box-42",
						Method:     "GET",
						Host:       "api.github.com",
						TaintLevel: 0,
						Decision:   "ALLOW",
						Reason:     "allowlisted",
					},
				},
				NextSeq:      12,
				Dropped:      0,
				ProxyEnabled: true,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "test-admin-token",
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()
	h, err := cli.Health(ctx)
	if err != nil || h.Status != "ok" || !h.AuthRequired {
		t.Fatalf("Health = %+v, err = %v", h, err)
	}

	arch, err := cli.Architecture(ctx)
	if err != nil || arch.Version != "0.2.0" || !arch.MicroVMReady {
		t.Fatalf("Architecture = %+v, err = %v", arch, err)
	}

	rings, err := cli.Rings(ctx)
	if err != nil || len(rings) != 1 || rings[0].RingID != "ring-1" {
		t.Fatalf("Rings = %+v, err = %v", rings, err)
	}

	approvals, err := cli.Approvals(ctx)
	if err != nil || len(approvals) != 1 || approvals[0].ID != "apr-1" {
		t.Fatalf("Approvals = %+v, err = %v", approvals, err)
	}

	evResp, err := cli.GateEvents(ctx, client.EventQuery{
		Limit:    25,
		SinceSeq: 10,
		BoxID:    "box-42",
	})
	if err != nil {
		t.Fatalf("GateEvents err = %v", err)
	}
	if !evResp.ProxyEnabled || evResp.NextSeq != 12 || len(evResp.Events) != 1 || evResp.Events[0].Decision != "ALLOW" {
		t.Fatalf("GateEvents unexpected response: %+v", evResp)
	}

	// Verify APIError on 401.
	badCli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "wrong-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = badCli.Health(ctx)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || !strings.Contains(apiErr.Error(), "unauthorized") {
		t.Fatalf("expected 401 APIError, got %v", err)
	}

	// Verify APIError.RawBody truncation at 512 bytes.
	longErr := &client.APIError{
		StatusCode: http.StatusBadGateway,
		RawBody:    strings.Repeat("x", 1024),
	}
	msg := longErr.Error()
	if !strings.HasSuffix(msg, "...") || len(msg) > 540 {
		t.Fatalf("expected truncated RawBody error, got len=%d", len(msg))
	}
}

func TestGateConnectorAndOutboxEndpoints(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/connectors":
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
						DefaultTaint:   1,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/outbox":
			q := r.URL.Query()
			if q.Get("repoDir") != "/srv/repo" || q.Get("box_id") != "box-1" || q.Get("status") != "draft" {
				t.Fatalf("unexpected outbox query: %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(client.OutboxResponse{
				RepoDir: "/srv/repo",
				Items: []client.OutboxItem{
					{
						ID:        "act-1",
						Seq:       3,
						BoxID:     "box-1",
						Connector: "git",
						Operation: "push",
						Target:    "github.com/org/repo",
						Status:    "draft",
					},
				},
				Counts: client.OutboxCounts{Draft: 1},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/observe":
			var req client.ObserveRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.Connector != "ssh" || req.Target != "203.0.113.10" {
				t.Fatalf("unexpected observe req: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(client.ObserveResponse{
				ProvenanceSHA256: "abc123",
				TaintWatermark:   2,
				Data:             "status ok",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/stage":
			var req client.StageRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.Connector != "email" || req.Operation != "send" {
				t.Fatalf("unexpected stage req: %+v", req)
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.DraftResponse{
				ID:        "act-2",
				Seq:       4,
				BoxID:     req.BoxID,
				Connector: req.Connector,
				Operation: req.Operation,
				Target:    req.Target,
				Status:    "draft",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/cancel":
			var req struct {
				RepoDir  string `json:"repo_dir"`
				ActionID string `json:"action_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.ActionID != "act-2" {
				t.Fatalf("unexpected cancel action_id: %q", req.ActionID)
			}
			_ = json.NewEncoder(w).Encode(client.CancelResponse{
				Status:   "cancelled",
				ActionID: "act-2",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/gate/dispatch":
			var req client.DispatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(client.CollapseResult{
				TxID:        req.TxID,
				NewRevision: 9,
				NewBase:     "base-9",
				Receipts:    map[string]string{"act-1": "rcpt-1"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "test-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	conns, err := cli.Connectors(ctx, "/srv/repo")
	if err != nil || len(conns.Connectors) != 1 || conns.Connectors[0].Name != "git" {
		t.Fatalf("Connectors = %+v, err = %v", conns, err)
	}

	ob, err := cli.Outbox(ctx, client.OutboxQuery{RepoDir: "/srv/repo", BoxID: "box-1", Status: "draft"})
	if err != nil || ob.Counts.Draft != 1 || len(ob.Items) != 1 || ob.Items[0].ID != "act-1" {
		t.Fatalf("Outbox = %+v, err = %v", ob, err)
	}

	obs, err := cli.Observe(ctx, client.ObserveRequest{
		RepoDir:   "/srv/repo",
		BoxID:     "box-1",
		Connector: "ssh",
		Target:    "203.0.113.10",
	})
	if err != nil || obs.TaintWatermark != 2 || obs.Data != "status ok" {
		t.Fatalf("Observe = %+v, err = %v", obs, err)
	}

	draft, err := cli.Stage(ctx, client.StageRequest{
		RepoDir:   "/srv/repo",
		BoxID:     "box-1",
		Connector: "email",
		Operation: "send",
		Target:    "team@example.com",
		Payload:   json.RawMessage(`{"subject":"hi"}`),
	})
	if err != nil || draft.ID != "act-2" || draft.Status != "draft" {
		t.Fatalf("Stage = %+v, err = %v", draft, err)
	}

	can, err := cli.Cancel(ctx, "/srv/repo", "act-2")
	if err != nil || can.Status != "cancelled" || can.ActionID != "act-2" {
		t.Fatalf("Cancel = %+v, err = %v", can, err)
	}

	disp, err := cli.Dispatch(ctx, client.DispatchRequest{RepoDir: "/srv/repo", TxID: "tx-7"})
	if err != nil || disp.NewRevision != 9 || disp.Receipts["act-1"] != "rcpt-1" {
		t.Fatalf("Dispatch = %+v, err = %v", disp, err)
	}
}

func TestDay3ClientMethodsAndErrors(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-42/approve":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-42", Allowed: true})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/apr-42/deny":
			_ = json.NewEncoder(w).Encode(client.ApprovalDecisionResponse{ID: "apr-42", Allowed: false})
		case r.Method == http.MethodPost && r.URL.Path == "/approvals/missing/approve":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "approval not found"})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/rings":
			var req client.RingIdentity
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(client.EnrollRingResponse{Enrolled: req})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/pending":
			if got := r.URL.Query().Get("repoDir"); got != "" && got != "/srv/repo" {
				t.Fatalf("unexpected repoDir query: %q", got)
			}
			_ = json.NewEncoder(w).Encode(client.PendingResponse{
				Revision: "r12",
				Base:     "base-12",
				Candidates: []client.CandidateSummary{
					{
						BranchID:     "br-1",
						GoalID:       "goal-1",
						ComposedFrom: []string{"br-0"},
						ReadSet:      []string{"README.md"},
						ReadSetKnown: true,
						Proof: client.JudgeProof{
							JudgeID:        "judge-1",
							Revision:       "r12",
							Base:           "base-12",
							DiffDigest:     "diff-hex",
							DraftDigest:    "draft-hex",
							ProposalDigest: "prop-hex",
							ProbeOutput:    "ok",
							SignatureHex:   "sig-hex",
							VerifiedAt:     now,
							Brief: client.JudgeBrief{
								PolicyVersion: "v1",
								Revision:      "r12",
								Base:          "base-12",
								FilesChanged:  []string{"README.md"},
								DraftPreviews: []string{"git push origin main"},
								TaintLevel:    1,
								RuleID:        "rule-1",
								ResidualCount: 0,
								DisplayDigest: "disp-hex",
								SummaryDigest: "sum-hex",
							},
						},
					},
				},
				Obligations: []any{},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/collapse":
			var req client.CollapseRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.BranchID != "br-1" || req.Seal.RingID != "ring-abc" {
				t.Fatalf("unexpected collapse req: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(client.CollapseResult{
				TxID:        "tx-99",
				NewRevision: 13,
				NewBase:     "base-13",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/outbox":
			_ = json.NewEncoder(w).Encode(client.OutboxResponse{
				RepoDir: "/srv/repo",
				Counts:  client.OutboxCounts{Draft: 1},
				ProxyStaged: []client.ProxyStagedItem{
					{
						ID:            "px-1",
						BoxID:         "box-9",
						SessionKey:    "sess-1",
						Driver:        "container",
						Method:        "POST",
						TargetHost:    "api.example.com",
						TargetPath:    "/v1/items",
						PayloadSHA256: "deadbeef",
						CreatedAt:     now,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/gate/events":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "admin token required"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// DecideApproval approve & deny.
	dec, err := cli.DecideApproval(ctx, "apr-42", true)
	if err != nil || dec.ID != "apr-42" || !dec.Allowed {
		t.Fatalf("DecideApproval(approve) = %+v, err = %v", dec, err)
	}
	dec, err = cli.DecideApproval(ctx, "apr-42", false)
	if err != nil || dec.ID != "apr-42" || dec.Allowed {
		t.Fatalf("DecideApproval(deny) = %+v, err = %v", dec, err)
	}

	// Bad approval IDs rejected before network call.
	for _, badID := range []string{"", "   ", "a/b", `a\b`, "a?b", "a#b", "../x", "a..b"} {
		if _, err := cli.DecideApproval(ctx, badID, true); err == nil {
			t.Fatalf("expected bad approval ID %q to fail", badID)
		}
	}

	// 404 error mapping.
	if _, err := cli.DecideApproval(ctx, "missing", true); err == nil {
		t.Fatal("expected 404 error")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound || apiErr.Message != "approval not found" {
			t.Fatalf("unexpected 404 error: %v", err)
		}
	}

	// 403 error mapping.
	if _, err := cli.GateEvents(ctx, client.EventQuery{}); err == nil {
		t.Fatal("expected 403 error")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
			t.Fatalf("unexpected 403 error: %v", err)
		}
	}

	// EnrollRing.
	enrolled, err := cli.EnrollRing(ctx, client.RingIdentity{
		RingID:       "ring-abc",
		DeviceLabel:  "Workstation",
		PublicKeyHex: "001122",
	})
	if err != nil || enrolled.Enrolled.RingID != "ring-abc" {
		t.Fatalf("EnrollRing = %+v, err = %v", enrolled, err)
	}

	// Pending with and without repoDir.
	pend, err := cli.Pending(ctx, "")
	if err != nil || pend.Revision != "r12" || pend.Candidates[0].Proof.Revision != "r12" || pend.Candidates[0].Proof.Brief.Revision != "r12" || len(pend.Candidates) != 1 || pend.Candidates[0].Proof.Brief.DisplayDigest != "disp-hex" {
		t.Fatalf("Pending() = %+v, err = %v", pend, err)
	}
	pend, err = cli.Pending(ctx, "/srv/repo")
	if err != nil || pend.Base != "base-12" {
		t.Fatalf("Pending(repo) = %+v, err = %v", pend, err)
	}

	// Collapse.
	col, err := cli.Collapse(ctx, client.CollapseRequest{
		RepoDir:  "/srv/repo",
		BranchID: "br-1",
		Seal: client.RingSeal{
			RingID:         "ring-abc",
			Revision:       "r12",
			Base:           "base-12",
			ProposalDigest: "prop-hex",
			ProofSigHex:    "sig-hex",
			PolicyVersion:  "policy-v3.1",
			DisplayDigest:  "disp-hex",
			SummaryDigest:  "sum-hex",
			ApprovalID:     "apv-1",
			ExpiresAt:      now.Add(time.Minute).Format(time.RFC3339),
			SignatureHex:   "ring-sig-hex",
			SealedAt:       now.Format(time.RFC3339),
		},
	})
	if err != nil || col.TxID != "tx-99" || col.NewRevision != 13 {
		t.Fatalf("Collapse = %+v, err = %v", col, err)
	}

	// proxy_staged decoding in Outbox.
	ob, err := cli.Outbox(ctx, client.OutboxQuery{RepoDir: "/srv/repo"})
	if err != nil || len(ob.ProxyStaged) != 1 {
		t.Fatalf("Outbox proxy_staged = %+v, err = %v", ob, err)
	}
	ps := ob.ProxyStaged[0]
	if ps.ID != "px-1" || ps.Driver != "container" || ps.Method != "POST" || ps.TargetHost != "api.example.com" || ps.PayloadSHA256 != "deadbeef" {
		t.Fatalf("unexpected ProxyStagedItem: %+v", ps)
	}
}

func TestPendingDecodesStringRevisionR0(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v2/pending" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"revision":"r0","base":"base-0","candidates":[],"obligations":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "tok",
	})
	if err != nil {
		t.Fatal(err)
	}

	pend, err := cli.Pending(context.Background(), "")
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if pend.Revision != "r0" || pend.Base != "base-0" {
		t.Fatalf("Pending() = %+v, want Revision=\"r0\" Base=\"base-0\"", pend)
	}
}

func TestPendingDecodesProofContractDigests(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v2/pending" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"revision": "r3",
				"base": "base-3",
				"candidates": [{
					"branch_id": "br-digest",
					"goal_id": "goal-42",
					"read_set_known": true,
					"proof": {
						"judge_id": "judge-1",
						"revision": "r3",
						"base": "base-3",
						"goal_id": "goal-42",
						"goal_digest": "0123456789abcdef0123456789abcdef",
						"rule_suite_digest": "fedcba9876543210fedcba9876543210",
						"evidence_digest": "aaaaaaaaaaaaaaaa1111111111111111",
						"diff_digest": "diff-hex",
						"draft_digest": "draft-hex",
						"proposal_digest": "prop-hex",
						"probe_output": "ok",
						"signature_hex": "sig-hex",
						"brief": {"policy_version": "v1", "base": "base-3", "display_digest": "disp-hex"}
					}
				}],
				"obligations": []
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "tok",
	})
	if err != nil {
		t.Fatal(err)
	}

	pend, err := cli.Pending(context.Background(), "")
	if err != nil {
		t.Fatalf("Pending() error = %v", err)
	}
	if len(pend.Candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(pend.Candidates))
	}
	p := pend.Candidates[0].Proof
	if p.GoalID != "goal-42" ||
		p.GoalDigest != "0123456789abcdef0123456789abcdef" ||
		p.RuleSuiteDigest != "fedcba9876543210fedcba9876543210" ||
		p.EvidenceDigest != "aaaaaaaaaaaaaaaa1111111111111111" {
		t.Fatalf("unexpected contract digests in proof: %+v", p)
	}
}

func TestDiffAndDiscardEndpoints(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer diff-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/diff":
			q := r.URL.Query()
			if q.Get("repoDir") != "/srv/repo" || q.Get("branch") != "br-7" || q.Get("maxBytes") != "65536" {
				t.Fatalf("unexpected diff query: %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(client.DiffResponse{
				BranchID:       "br-7",
				Revision:       "r4",
				Base:           "base-4",
				DiffDigest:     "abc123",
				ProposalDigest: "prop-123",
				TotalFiles:     1,
				TotalAdditions: 3,
				TotalDeletions: 1,
				Files: []client.FileDiffView{
					{
						Path:      "README.md",
						Op:        "modify",
						SHA256:    "sha-readme",
						OldSize:   10,
						NewSize:   20,
						Additions: 3,
						Deletions: 1,
						Unified:   "@@ -1 +1 @@\n-old\n+new",
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/discard":
			var req client.DiscardRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			if req.RepoDir != "/srv/repo" || req.BranchID != "br-7" || req.Reason != "obsolete" {
				t.Fatalf("unexpected discard request: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(client.DiscardResponse{Status: "discarded", BranchID: "br-7"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "diff-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	diff, err := cli.Diff(ctx, "/srv/repo", "br-7", 65536)
	if err != nil {
		t.Fatalf("Diff err = %v", err)
	}
	if diff.BranchID != "br-7" || diff.DiffDigest != "abc123" || len(diff.Files) != 1 || diff.Files[0].Path != "README.md" || diff.Files[0].Additions != 3 {
		t.Fatalf("unexpected DiffResponse: %+v", diff)
	}

	// Validation errors fail before any network call.
	if _, err := cli.Diff(ctx, "/srv/repo", "  ", 0); err == nil {
		t.Fatal("expected empty branch to fail")
	}
	if _, err := cli.Diff(ctx, "/srv/repo", "br-7", -1); err == nil {
		t.Fatal("expected negative maxBytes to fail")
	}

	disc, err := cli.Discard(ctx, client.DiscardRequest{
		RepoDir:  "/srv/repo",
		BranchID: "br-7",
		Reason:   "obsolete",
	})
	if err != nil {
		t.Fatalf("Discard err = %v", err)
	}
	if disc.Status != "discarded" || disc.BranchID != "br-7" {
		t.Fatalf("unexpected DiscardResponse: %+v", disc)
	}
	if _, err := cli.Discard(ctx, client.DiscardRequest{RepoDir: "/srv/repo", BranchID: " "}); err == nil {
		t.Fatal("expected empty branch_id to fail")
	}
}

func TestGateSessionEndpoints(t *testing.T) {
	caPEM, srvCert := generateTestCAAndServerCert(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var createCalls, revokeCalls int
	var gotRevokeMethod, gotRevokeQuery, gotRevokeBody string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer session-admin" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		switch r.URL.Path {
		case "/v2/gate/sessions":
			switch r.Method {
			case http.MethodPost:
				createCalls++
				var req client.GateSessionRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode create request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch req.SessionID {
				case "missing-token":
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"session_id":"missing-token","token":"","repo_dir":"/srv/repo","expires_at":"2026-12-22T00:05:00Z","ttl_seconds":300,"taint_watermark":0}`))
				case "orphan-session":
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"token":"bxs_orphan","session_id":""}`))
				case "conflict":
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "session already exists"})
				case "rate-limited":
					w.WriteHeader(http.StatusTooManyRequests)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "too many sessions"})
				default:
					if req.RepoDir != "/srv/repo" || req.TTLSeconds != 300 {
						t.Errorf("unexpected create request: %+v", req)
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{
						"session_id": "wrap-1",
						"token": "eph_secret_tok_123",
						"repo_dir": "/srv/repo",
						"gate_url": "https://127.0.0.1:9443",
						"expires_at": "2026-12-22T00:05:00Z",
						"ttl_seconds": 300,
						"taint_watermark": 2
					}`))
				}
			case http.MethodDelete:
				revokeCalls++
				gotRevokeMethod = r.Method
				gotRevokeQuery = r.URL.RawQuery
				body, _ := io.ReadAll(r.Body)
				gotRevokeBody = strings.TrimSpace(string(body))
				if r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("expected application/json Content-Type, got %q", r.Header.Get("Content-Type"))
				}
				var req client.RevokeGateSessionRequest
				if err := json.Unmarshal(body, &req); err != nil {
					t.Errorf("decode revoke request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.Token == "forbidden-tok" {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "session owner mismatch"})
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"revoked","revoked":true}`))
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	defer srv.Close()

	cli, err := client.New(client.Config{
		Remote:     srv.URL,
		CACertPath: caPath,
		Token:      "session-admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 201 success with full raw wire contract.
	rec, err := cli.CreateGateSession(ctx, client.GateSessionRequest{
		RepoDir:    "  /srv/repo  ",
		SessionID:  "  wrap-1  ",
		TTLSeconds: 300,
	})
	if err != nil {
		t.Fatalf("CreateGateSession err = %v", err)
	}
	if rec.SessionID != "wrap-1" || rec.Token != "eph_secret_tok_123" || rec.RepoDir != "/srv/repo" ||
		rec.GateURL != "https://127.0.0.1:9443" || rec.ExpiresAt != "2026-12-22T00:05:00Z" ||
		rec.TTLSeconds != 300 || rec.TaintWatermark != 2 {
		t.Fatalf("unexpected receipt: %+v", rec)
	}

	// Empty token in 201 receipt fails closed.
	if _, err := cli.CreateGateSession(ctx, client.GateSessionRequest{SessionID: "missing-token"}); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("expected empty token receipt to fail closed, got %v", err)
	}

	// Non-empty token with empty session_id fails closed and best-effort revokes the orphan token.
	revokesBefore := revokeCalls
	if _, err := cli.CreateGateSession(ctx, client.GateSessionRequest{SessionID: "orphan-session"}); err == nil || !strings.Contains(err.Error(), "session_id") {
		t.Fatalf("expected orphan token receipt to fail closed, got %v", err)
	}
	if revokeCalls != revokesBefore+1 {
		t.Fatalf("expected 1 orphan cleanup revoke (calls %d -> %d)", revokesBefore, revokeCalls)
	}
	if gotRevokeMethod != http.MethodDelete || gotRevokeQuery != "" || gotRevokeBody != `{"token":"bxs_orphan"}` {
		t.Fatalf("unexpected orphan revoke request: method=%q query=%q body=%q", gotRevokeMethod, gotRevokeQuery, gotRevokeBody)
	}

	// Negative TTL fails before any network call.
	before := createCalls
	if _, err := cli.CreateGateSession(ctx, client.GateSessionRequest{TTLSeconds: -1}); err == nil {
		t.Fatal("expected negative TTL to fail closed")
	}
	if createCalls != before {
		t.Fatalf("negative TTL must not call server (calls %d -> %d)", before, createCalls)
	}

	// 409 and 429 error propagation.
	for _, tc := range []struct {
		sid    string
		status int
		msg    string
	}{
		{"conflict", http.StatusConflict, "session already exists"},
		{"rate-limited", http.StatusTooManyRequests, "too many sessions"},
	} {
		_, err := cli.CreateGateSession(ctx, client.GateSessionRequest{SessionID: tc.sid})
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status || apiErr.Message != tc.msg {
			t.Fatalf("CreateGateSession(%s) err = %v, want HTTP %d %q", tc.sid, err, tc.status, tc.msg)
		}
	}

	// DELETE success with JSON body and empty query string.
	rev, err := cli.RevokeGateSession(ctx, "  eph_secret_tok_123  ")
	if err != nil {
		t.Fatalf("RevokeGateSession err = %v", err)
	}
	if rev.Status != "revoked" || !rev.Revoked {
		t.Fatalf("unexpected revoke response: %+v", rev)
	}
	if gotRevokeMethod != http.MethodDelete {
		t.Fatalf("revoke method = %q, want DELETE", gotRevokeMethod)
	}
	if gotRevokeQuery != "" {
		t.Fatalf("revoke URL query must be empty, got %q", gotRevokeQuery)
	}
	if gotRevokeBody != `{"token":"eph_secret_tok_123"}` {
		t.Fatalf("revoke body = %q", gotRevokeBody)
	}

	// Empty token fails before any network call.
	beforeRevokes := revokeCalls
	if _, err := cli.RevokeGateSession(ctx, "   "); err == nil {
		t.Fatal("expected empty token to fail closed")
	}
	if revokeCalls != beforeRevokes {
		t.Fatal("empty token must not call server")
	}

	// 403 error propagation.
	_, err = cli.RevokeGateSession(ctx, "forbidden-tok")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Message != "session owner mismatch" {
		t.Fatalf("RevokeGateSession(403) err = %v", err)
	}
}

func diffDigestForTest(base string, files []client.FileDiffView) string {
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

func TestVerifyDiffDigest(t *testing.T) {
	// Fixed expected hex vector:
	//   base=base-1
	//   add:a/dir/c.txt:sha-a
	//   modify:b.txt:sha-b
	const expectedHex = "9dfecff291d5b697371cffc09b4973eaaeddcdb3175269ad9596c730ceba99e4"

	valid := &client.DiffResponse{
		Base:       "base-1",
		DiffDigest: expectedHex,
		Files: []client.FileDiffView{
			{Path: "b.txt", Op: "modify", SHA256: "sha-b"},
			{Path: `a\dir\c.txt`, Op: "add", SHA256: "sha-a"},
		},
	}
	if err := client.VerifyDiffDigest(valid); err != nil {
		t.Fatalf("VerifyDiffDigest(valid) = %v", err)
	}

	// Case-insensitive and whitespace-tolerant digest comparison.
	upper := *valid
	upper.DiffDigest = "  " + strings.ToUpper(expectedHex) + "\n"
	if err := client.VerifyDiffDigest(&upper); err != nil {
		t.Fatalf("VerifyDiffDigest(upper) = %v", err)
	}

	// Tampered content must mismatch.
	tampered := *valid
	tampered.Files = []client.FileDiffView{
		{Path: "b.txt", Op: "modify", SHA256: "sha-b"},
		{Path: `a\dir\c.txt`, Op: "add", SHA256: "sha-a-tampered"},
	}
	if err := client.VerifyDiffDigest(&tampered); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("expected tamper mismatch, got %v", err)
	}

	// Nil response and empty digest fail closed.
	if err := client.VerifyDiffDigest(nil); err == nil {
		t.Fatal("expected nil response to fail")
	}
	if err := client.VerifyDiffDigest(&client.DiffResponse{Base: "base-1"}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty digest error, got %v", err)
	}

	// Empty/whitespace path fails closed even with a matching digest.
	emptyPathFiles := []client.FileDiffView{{Path: "   ", Op: "add", SHA256: "x"}}
	emptyPath := &client.DiffResponse{
		Base:       "base-1",
		DiffDigest: diffDigestForTest("base-1", emptyPathFiles),
		Files:      emptyPathFiles,
	}
	if err := client.VerifyDiffDigest(emptyPath); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty path error, got %v", err)
	}

	// Duplicate normalized paths fail closed even with a matching digest.
	dupFiles := []client.FileDiffView{
		{Path: "a/b.txt", Op: "modify", SHA256: "sha-1"},
		{Path: `a\b.txt`, Op: "add", SHA256: "sha-2"},
	}
	dup := &client.DiffResponse{
		Base:       "base-1",
		DiffDigest: diffDigestForTest("base-1", dupFiles),
		Files:      dupFiles,
	}
	if err := client.VerifyDiffDigest(dup); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate path error, got %v", err)
	}
}
