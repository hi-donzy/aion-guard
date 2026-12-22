package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxResponseBytes = 16 << 20 // 16 MiB

// Config configures an exclusive-CA TLS 1.3 boled client.
type Config struct {
	Remote     string
	CACertPath string
	Token      string
	TokenFile  string
	Timeout    time.Duration
}

// Client communicates with boled exclusively over its public HTTPS /v2/* and /approvals wire protocol.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// New constructs a fail-closed boled client.
// Remote https:// URLs require a valid PEM CA certificate file and pin TLS 1.3 exclusively to it.
// Remote http:// URLs are rejected unless the host is loopback (127.0.0.1, ::1, or localhost).
func New(cfg Config) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.Remote)
	if rawURL == "" {
		return nil, errors.New("client: remote URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("client: invalid remote URL: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("client: remote URL must include host")
	}

	var tlsCfg *tls.Config
	switch strings.ToLower(u.Scheme) {
	case "https":
		caPath := strings.TrimSpace(cfg.CACertPath)
		if caPath == "" {
			return nil, errors.New("client: https remote requires CA certificate pinning (--ca-cert / BOLE_CA_CERT)")
		}
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("client: read CA cert %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("client: no valid PEM certificates found in %q", caPath)
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("client: plaintext http:// is forbidden for non-loopback host %q (use https:// with --ca-cert)", u.Hostname())
		}
	default:
		return nil, fmt.Errorf("client: unsupported URL scheme %q (must be https or loopback http)", u.Scheme)
	}

	token, err := resolveToken(cfg.Token, cfg.TokenFile)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	return &Client{
		baseURL: strings.TrimRight(u.String(), "/"),
		token:   token,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// BaseURL returns the normalized base URL of the remote boled daemon.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// IsLoopbackHost reports whether host is localhost or a loopback IP address.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func resolveToken(token, tokenFile string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		return t, nil
	}
	if tf := strings.TrimSpace(tokenFile); tf != "" {
		b, err := os.ReadFile(tf)
		if err != nil {
			return "", fmt.Errorf("client: read token file %q: %w", tf, err)
		}
		t := strings.TrimSpace(string(b))
		if t == "" {
			return "", fmt.Errorf("client: token file %q is empty", tf)
		}
		return t, nil
	}
	return "", nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("client: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("client: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("client: read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			RawBody:    strings.TrimSpace(string(raw)),
		}
		var errPayload struct {
			Error  string `json:"error"`
			Output string `json:"output"`
		}
		if json.Unmarshal(raw, &errPayload) == nil {
			apiErr.Message = errPayload.Error
			apiErr.Output = errPayload.Output
		}
		return apiErr
	}

	if respBody != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("client: decode response from %s: %w", path, err)
		}
	}
	return nil
}

// Health queries GET /health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Architecture queries GET /v2/architecture.
func (c *Client) Architecture(ctx context.Context) (*ArchitectureResponse, error) {
	var out ArchitectureResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v2/architecture", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Rings queries GET /v2/rings.
func (c *Client) Rings(ctx context.Context) ([]RingIdentity, error) {
	var out []RingIdentity
	if err := c.doJSON(ctx, http.MethodGet, "/v2/rings", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Approvals queries GET /approvals.
func (c *Client) Approvals(ctx context.Context) ([]ApprovalRequest, error) {
	var out []ApprovalRequest
	if err := c.doJSON(ctx, http.MethodGet, "/approvals", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GateEvents queries GET /v2/gate/events with optional limit, since_seq, and box_id filters.
func (c *Client) GateEvents(ctx context.Context, query EventQuery) (*GateEventsResponse, error) {
	q := url.Values{}
	if query.Limit > 0 {
		q.Set("limit", strconv.Itoa(query.Limit))
	}
	if query.SinceSeq > 0 {
		q.Set("since_seq", strconv.FormatUint(query.SinceSeq, 10))
	}
	if boxID := strings.TrimSpace(query.BoxID); boxID != "" {
		q.Set("box_id", boxID)
	}
	path := "/v2/gate/events"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out GateEventsResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Connectors queries GET /v2/gate/connectors with an optional repoDir filter.
func (c *Client) Connectors(ctx context.Context, repoDir string) (*ConnectorsResponse, error) {
	path := "/v2/gate/connectors"
	if rd := strings.TrimSpace(repoDir); rd != "" {
		q := url.Values{}
		q.Set("repoDir", rd)
		path += "?" + q.Encode()
	}
	var out ConnectorsResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Outbox queries GET /v2/gate/outbox with optional repoDir, box_id, and status filters.
func (c *Client) Outbox(ctx context.Context, query OutboxQuery) (*OutboxResponse, error) {
	q := url.Values{}
	if rd := strings.TrimSpace(query.RepoDir); rd != "" {
		q.Set("repoDir", rd)
	}
	if boxID := strings.TrimSpace(query.BoxID); boxID != "" {
		q.Set("box_id", boxID)
	}
	if status := strings.TrimSpace(query.Status); status != "" {
		q.Set("status", status)
	}
	path := "/v2/gate/outbox"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out OutboxResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Observe sends POST /v2/gate/observe to perform a provenance-tracked read through a Gate connector.
func (c *Client) Observe(ctx context.Context, req ObserveRequest) (*ObserveResponse, error) {
	var out ObserveResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/observe", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Stage sends POST /v2/gate/stage to stage a draft outbound action in boled's outbox.
func (c *Client) Stage(ctx context.Context, req StageRequest) (*DraftResponse, error) {
	var out DraftResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/stage", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Cancel sends POST /v2/gate/cancel to cancel a staged outbox action.
func (c *Client) Cancel(ctx context.Context, repoDir, actionID string) (*CancelResponse, error) {
	req := struct {
		RepoDir  string `json:"repo_dir"`
		ActionID string `json:"action_id"`
	}{
		RepoDir:  repoDir,
		ActionID: actionID,
	}
	var out CancelResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/cancel", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Dispatch sends POST /v2/gate/dispatch to dispatch or retry staged outbox actions.
func (c *Client) Dispatch(ctx context.Context, req DispatchRequest) (*CollapseResult, error) {
	var out CollapseResult
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/dispatch", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecideApproval sends POST /approvals/{id}/approve or /deny to resolve a pending approval hold.
func (c *Client) DecideApproval(ctx context.Context, id string, allow bool) (*ApprovalDecisionResponse, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" || strings.ContainsAny(cleanID, `/\?#`) || strings.Contains(cleanID, "..") {
		return nil, errors.New("client: invalid approval ID")
	}
	action := "deny"
	if allow {
		action = "approve"
	}
	path := "/approvals/" + url.PathEscape(cleanID) + "/" + action
	var out ApprovalDecisionResponse
	if err := c.doJSON(ctx, http.MethodPost, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnrollRing sends POST /v2/rings to register an Edge Ring public key identity.
func (c *Client) EnrollRing(ctx context.Context, id RingIdentity) (*EnrollRingResponse, error) {
	var out EnrollRingResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/rings", id, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Pending queries GET /v2/pending with an optional repoDir filter.
func (c *Client) Pending(ctx context.Context, repoDir string) (*PendingResponse, error) {
	path := "/v2/pending"
	if rd := strings.TrimSpace(repoDir); rd != "" {
		q := url.Values{}
		q.Set("repoDir", rd)
		path += "?" + q.Encode()
	}
	var out PendingResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Collapse sends POST /v2/collapse to commit a Ring-sealed candidate across Point-A.
func (c *Client) Collapse(ctx context.Context, req CollapseRequest) (*CollapseResult, error) {
	var out CollapseResult
	if err := c.doJSON(ctx, http.MethodPost, "/v2/collapse", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Diff queries GET /v2/diff for a candidate branch's bounded unified diff.
func (c *Client) Diff(ctx context.Context, repoDir, branch string, maxBytes int) (*DiffResponse, error) {
	cleanBranch := strings.TrimSpace(branch)
	if cleanBranch == "" {
		return nil, errors.New("client: diff branch is required")
	}
	if maxBytes < 0 {
		return nil, errors.New("client: diff maxBytes must be >= 0")
	}
	q := url.Values{}
	if rd := strings.TrimSpace(repoDir); rd != "" {
		q.Set("repoDir", rd)
	}
	q.Set("branch", cleanBranch)
	if maxBytes > 0 {
		q.Set("maxBytes", strconv.Itoa(maxBytes))
	}
	var out DiffResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v2/diff?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Discard sends POST /v2/discard to discard a pending candidate branch.
func (c *Client) Discard(ctx context.Context, req DiscardRequest) (*DiscardResponse, error) {
	req.RepoDir = strings.TrimSpace(req.RepoDir)
	req.BranchID = strings.TrimSpace(req.BranchID)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.BranchID == "" {
		return nil, errors.New("client: discard branch_id is required")
	}
	var out DiscardResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v2/discard", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateGateSession sends POST /v2/gate/sessions to mint an ephemeral Gate proxy session.
func (c *Client) CreateGateSession(ctx context.Context, req GateSessionRequest) (*GateSessionReceipt, error) {
	req.RepoDir = strings.TrimSpace(req.RepoDir)
	req.SessionID = strings.TrimSpace(req.SessionID)
	if req.TTLSeconds < 0 {
		return nil, errors.New("client: gate session ttl_seconds must be >= 0")
	}
	var out GateSessionReceipt
	if err := c.doJSON(ctx, http.MethodPost, "/v2/gate/sessions", req, &out); err != nil {
		return nil, err
	}
	if strings.TrimSpace(out.SessionID) == "" {
		if tok := strings.TrimSpace(out.Token); tok != "" {
			revokeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = c.RevokeGateSession(revokeCtx, tok)
		}
		return nil, errors.New("client: gate session receipt missing session_id")
	}
	if strings.TrimSpace(out.Token) == "" {
		return nil, errors.New("client: gate session receipt missing token")
	}
	return &out, nil
}

// RevokeGateSession sends DELETE /v2/gate/sessions with the token in the JSON body (never in the URL).
func (c *Client) RevokeGateSession(ctx context.Context, token string) (*RevokeGateSessionResponse, error) {
	cleanToken := strings.TrimSpace(token)
	if cleanToken == "" {
		return nil, errors.New("client: gate session token is required")
	}
	var out RevokeGateSessionResponse
	if err := c.doJSON(ctx, http.MethodDelete, "/v2/gate/sessions", RevokeGateSessionRequest{Token: cleanToken}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyDiffDigest recomputes boled's canonical diff digest over the returned file entries.
// It fails closed on a nil response, an empty digest, an empty or duplicate normalized path,
// or any mismatch against diff_digest.
func VerifyDiffDigest(resp *DiffResponse) error {
	if resp == nil {
		return errors.New("diff_digest verification failed: nil diff response")
	}
	want := strings.ToLower(strings.TrimSpace(resp.DiffDigest))
	if want == "" {
		return errors.New("diff_digest verification failed: empty diff_digest")
	}

	type normalizedFile struct {
		op     string
		path   string
		sha256 string
	}
	files := make([]normalizedFile, 0, len(resp.Files))
	seen := make(map[string]bool, len(resp.Files))
	for i, f := range resp.Files {
		if strings.TrimSpace(f.Path) == "" {
			return fmt.Errorf("diff_digest verification failed: file[%d] has empty path", i)
		}
		normPath := strings.ReplaceAll(f.Path, "\\", "/")
		if seen[normPath] {
			return fmt.Errorf("diff_digest verification failed: duplicate normalized file path %q", normPath)
		}
		seen[normPath] = true
		files = append(files, normalizedFile{op: f.Op, path: normPath, sha256: f.SHA256})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	h := sha256.New()
	fmt.Fprintf(h, "base=%s\n", resp.Base)
	for _, f := range files {
		fmt.Fprintf(h, "%s:%s:%s\n", f.op, f.path, f.sha256)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("diff_digest verification failed: got %s, want %s", got, want)
	}
	return nil
}
