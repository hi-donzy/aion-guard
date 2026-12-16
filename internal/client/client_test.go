package client_test

import (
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
