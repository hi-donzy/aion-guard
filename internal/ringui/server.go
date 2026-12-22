package ringui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
)

// DefaultListenAddr is the default loopback bind address for the Edge Ring Guard Console.
const DefaultListenAddr = "127.0.0.1:49991"

const (
	maxRequestBodyBytes = 1 << 20 // 1 MiB
	cspPolicy           = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)

//go:embed static/*
var staticFS embed.FS

// ValidateLoopbackListen ensures addr has a host:port and binds strictly to a loopback host.
func ValidateLoopbackListen(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("ringui: listen address is required")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("ringui: invalid listen address %q: %w", addr, err)
	}
	if strings.TrimSpace(port) == "" {
		return fmt.Errorf("ringui: listen address %q must include port", addr)
	}
	if !client.IsLoopbackHost(host) {
		return fmt.Errorf("ringui: non-loopback listen host %q is forbidden (must be 127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

// Server serves the local Edge Ring Guard Console and proxies API calls to boled.
type Server struct {
	client         *client.Client
	listenAddr     string
	defaultRepoDir string
	handler        http.Handler
}

// NewServer constructs a fail-closed loopback Edge Ring Guard Console server.
func NewServer(cli *client.Client, listenAddr, defaultRepoDir string) (*Server, error) {
	if cli == nil {
		return nil, errors.New("ringui: boled client is required")
	}
	if err := ValidateLoopbackListen(listenAddr); err != nil {
		return nil, err
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("ringui: load embedded static assets: %w", err)
	}

	s := &Server{
		client:         cli,
		listenAddr:     strings.TrimSpace(listenAddr),
		defaultRepoDir: strings.TrimSpace(defaultRepoDir),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/rings", s.handleListRings)
	mux.HandleFunc("POST /api/rings", s.handleEnrollRing)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/approvals", s.handleApprovals)
	mux.HandleFunc("POST /api/approvals/{id}/approve", s.handleApprove)
	mux.HandleFunc("POST /api/approvals/{id}/deny", s.handleDeny)
	mux.HandleFunc("GET /api/outbox", s.handleOutbox)
	mux.HandleFunc("POST /api/outbox/cancel", s.handleOutboxCancel)
	mux.HandleFunc("POST /api/outbox/dispatch", s.handleOutboxDispatch)
	mux.HandleFunc("GET /api/pending", s.handlePending)
	mux.HandleFunc("POST /api/collapse", s.handleCollapse)
	mux.HandleFunc("GET /api/diff", s.handleDiff)
	mux.HandleFunc("POST /api/discard", s.handleDiscard)
	mux.Handle("/", http.FileServer(http.FS(sub)))

	s.handler = s.securityMiddleware(mux)
	return s, nil
}

// ListenAddr returns the configured loopback listen address.
func (s *Server) ListenAddr() string {
	return s.listenAddr
}

// Handler returns the HTTP handler with strict security middleware attached.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe binds the loopback TCP listener and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("ringui: listen %s: %w", s.listenAddr, err)
	}

	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", cspPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if !isLoopbackRequestHost(r.Host) {
			writeErrorJSON(w, http.StatusForbidden, "forbidden: non-loopback Host header")
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				expectedOrigin := "http://" + r.Host
				origin := r.Header.Get("Origin")
				if origin == "" || origin != expectedOrigin {
					writeErrorJSON(w, http.StatusForbidden, "forbidden: invalid or missing Origin header")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isLoopbackRequestHost(rawHost string) bool {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	return client.IsLoopbackHost(host)
}

type statusResponse struct {
	Remote           string                       `json:"remote"`
	DefaultRepoDir   string                       `json:"default_repo_dir,omitempty"`
	Health           *client.HealthResponse       `json:"health"`
	Architecture     *client.ArchitectureResponse `json:"architecture"`
	Rings            []client.RingIdentity        `json:"rings"`
	ConnectorsStatus string                       `json:"connectors_status"`
	Connectors       *client.ConnectorsResponse   `json:"connectors,omitempty"`
	EventsStatus     string                       `json:"events_status"`
	Events           *client.GateEventsResponse   `json:"events,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	health, err := s.client.Health(ctx)
	if err != nil {
		writeClientError(w, err)
		return
	}
	arch, err := s.client.Architecture(ctx)
	if err != nil {
		writeClientError(w, err)
		return
	}
	rings, err := s.client.Rings(ctx)
	if err != nil {
		writeClientError(w, err)
		return
	}

	resp := statusResponse{
		Remote:           s.client.BaseURL(),
		DefaultRepoDir:   s.defaultRepoDir,
		Health:           health,
		Architecture:     arch,
		Rings:            rings,
		ConnectorsStatus: "ok",
		EventsStatus:     "ok",
	}

	conns, err := s.client.Connectors(ctx, s.defaultRepoDir)
	if err != nil {
		if isForbiddenErr(err) {
			resp.ConnectorsStatus = "admin_required"
		} else {
			writeClientError(w, err)
			return
		}
	} else {
		resp.Connectors = conns
	}

	evts, err := s.client.GateEvents(ctx, client.EventQuery{Limit: 10})
	if err != nil {
		if isForbiddenErr(err) {
			resp.EventsStatus = "admin_required"
		} else {
			writeClientError(w, err)
			return
		}
	} else {
		resp.Events = evts
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListRings(w http.ResponseWriter, r *http.Request) {
	rings, err := s.client.Rings(r.Context())
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rings)
}

func (s *Server) handleEnrollRing(w http.ResponseWriter, r *http.Request) {
	var id client.RingIdentity
	if err := decodeJSONBody(r, &id); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := s.client.EnrollRing(r.Context(), id)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	query := client.EventQuery{
		BoxID: strings.TrimSpace(q.Get("box_id")),
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			writeErrorJSON(w, http.StatusBadRequest, "invalid limit query parameter")
			return
		}
		query.Limit = n
	}
	if rawSeq := strings.TrimSpace(q.Get("since_seq")); rawSeq != "" {
		n, err := strconv.ParseUint(rawSeq, 10, 64)
		if err != nil {
			writeErrorJSON(w, http.StatusBadRequest, "invalid since_seq query parameter")
			return
		}
		query.SinceSeq = n
	}
	resp, err := s.client.GateEvents(r.Context(), query)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	approvals, err := s.client.Approvals(r.Context())
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, approvals)
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	s.handleApprovalDecision(w, r, true)
}

func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request) {
	s.handleApprovalDecision(w, r, false)
}

func (s *Server) handleApprovalDecision(w http.ResponseWriter, r *http.Request, allow bool) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || strings.ContainsAny(id, `/\?#`) || strings.Contains(id, "..") {
		writeErrorJSON(w, http.StatusBadRequest, "invalid approval ID")
		return
	}
	resp, err := s.client.DecideApproval(r.Context(), id, allow)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOutbox(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repoDir := strings.TrimSpace(q.Get("repoDir"))
	if repoDir == "" {
		repoDir = s.defaultRepoDir
	}
	resp, err := s.client.Outbox(r.Context(), client.OutboxQuery{
		RepoDir: repoDir,
		BoxID:   strings.TrimSpace(q.Get("box_id")),
		Status:  strings.TrimSpace(q.Get("status")),
	})
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOutboxCancel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoDir  string `json:"repo_dir"`
		ActionID string `json:"action_id"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	repoDir := strings.TrimSpace(req.RepoDir)
	if repoDir == "" {
		repoDir = s.defaultRepoDir
	}
	resp, err := s.client.Cancel(r.Context(), repoDir, strings.TrimSpace(req.ActionID))
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOutboxDispatch(w http.ResponseWriter, r *http.Request) {
	var req client.DispatchRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.RepoDir) == "" {
		req.RepoDir = s.defaultRepoDir
	}
	resp, err := s.client.Dispatch(r.Context(), req)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePending(w http.ResponseWriter, r *http.Request) {
	repoDir := strings.TrimSpace(r.URL.Query().Get("repoDir"))
	if repoDir == "" {
		repoDir = s.defaultRepoDir
	}
	resp, err := s.client.Pending(r.Context(), repoDir)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCollapse(w http.ResponseWriter, r *http.Request) {
	var req client.CollapseRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.RepoDir) == "" {
		req.RepoDir = s.defaultRepoDir
	}
	resp, err := s.client.Collapse(r.Context(), req)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	branch := strings.TrimSpace(q.Get("branch"))
	if branch == "" {
		writeErrorJSON(w, http.StatusBadRequest, "branch query parameter is required")
		return
	}
	repoDir := strings.TrimSpace(q.Get("repoDir"))
	if repoDir == "" {
		repoDir = s.defaultRepoDir
	}
	maxBytes := 0
	if rawMax := strings.TrimSpace(q.Get("maxBytes")); rawMax != "" {
		n, err := strconv.Atoi(rawMax)
		if err != nil || n < 0 {
			writeErrorJSON(w, http.StatusBadRequest, "invalid maxBytes query parameter")
			return
		}
		maxBytes = n
	}
	resp, err := s.client.Diff(r.Context(), repoDir, branch, maxBytes)
	if err != nil {
		writeClientError(w, err)
		return
	}
	if resp == nil || strings.TrimSpace(resp.BranchID) != branch {
		writeErrorJSON(w, http.StatusBadGateway, "upstream diff branch_id mismatch")
		return
	}
	if err := client.VerifyDiffDigest(resp); err != nil {
		writeErrorJSON(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDiscard(w http.ResponseWriter, r *http.Request) {
	var req client.DiscardRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	req.RepoDir = strings.TrimSpace(req.RepoDir)
	if req.RepoDir == "" {
		req.RepoDir = s.defaultRepoDir
	}
	req.BranchID = strings.TrimSpace(req.BranchID)
	if req.BranchID == "" {
		writeErrorJSON(w, http.StatusBadRequest, "branch_id is required")
		return
	}
	resp, err := s.client.Discard(r.Context(), req)
	if err != nil {
		writeClientError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func decodeJSONBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func isForbiddenErr(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

func writeClientError(w http.ResponseWriter, err error) {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		msg := apiErr.Message
		if msg == "" {
			msg = apiErr.Error()
		}
		writeErrorJSON(w, apiErr.StatusCode, msg)
		return
	}
	writeErrorJSON(w, http.StatusBadGateway, "upstream boled request failed")
}

func writeErrorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
