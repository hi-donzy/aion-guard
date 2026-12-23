package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/policy"
	"github.com/hi-donzy/aion-guard/internal/ringui"
	"github.com/hi-donzy/aion-guard/internal/wrap"
)

const version = "0.1.0"

type exitCodeError struct {
	code int
	err  error
}

func (e exitCodeError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

type globalConfig struct {
	remote    string
	caCert    string
	token     string
	tokenFile string
	jsonOut   bool
	timeout   time.Duration
}

func defaultGlobalConfig() globalConfig {
	return globalConfig{
		remote:    os.Getenv("BOLE_REMOTE"),
		caCert:    os.Getenv("BOLE_CA_CERT"),
		token:     os.Getenv("BOLE_TOKEN"),
		tokenFile: os.Getenv("BOLE_TOKEN_FILE"),
	}
}

func bindGlobalFlags(fs *flag.FlagSet, cfg *globalConfig) {
	fs.StringVar(&cfg.remote, "remote", cfg.remote, "boled base URL (env: BOLE_REMOTE)")
	fs.StringVar(&cfg.caCert, "ca-cert", cfg.caCert, "exclusive PEM CA cert path for TLS 1.3 pinning (env: BOLE_CA_CERT)")
	fs.StringVar(&cfg.token, "token", cfg.token, "bearer token (AdminToken or AgentToken; env: BOLE_TOKEN)")
	fs.StringVar(&cfg.tokenFile, "token-file", cfg.tokenFile, "path to file containing bearer token (env: BOLE_TOKEN_FILE)")
	fs.BoolVar(&cfg.jsonOut, "json", cfg.jsonOut, "emit JSON output")
	fs.DurationVar(&cfg.timeout, "timeout", cfg.timeout, "HTTP request timeout (e.g. 10s)")
}

func (g globalConfig) newClient() (*client.Client, error) {
	return client.New(client.Config{
		Remote:     g.remote,
		CACertPath: g.caCert,
		Token:      g.token,
		TokenFile:  g.tokenFile,
		Timeout:    g.timeout,
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var exitErr exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", exitErr.err)
			}
			os.Exit(exitErr.code)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cfg := defaultGlobalConfig()
	rootFS := flag.NewFlagSet("aion-guard", flag.ContinueOnError)
	rootFS.SetOutput(io.Discard)
	bindGlobalFlags(rootFS, &cfg)

	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(stderr)
			return nil
		}
		return err
	}

	rest := rootFS.Args()
	if len(rest) == 0 {
		printUsage(stderr)
		return errors.New("subcommand is required (version, status, doctor, policy, events, wrap, observe, stage, outbox, approvals, ring)")
	}

	switch rest[0] {
	case "version":
		return runVersion(cfg, rest[1:], stdout, stderr)
	case "status":
		return runStatus(ctx, cfg, rest[1:], stdout, stderr)
	case "doctor":
		return runDoctor(ctx, cfg, rest[1:], stdout, stderr)
	case "policy":
		return runPolicy(cfg, rest[1:], stdout, stderr)
	case "events":
		return runEvents(ctx, cfg, rest[1:], stdout, stderr)
	case "wrap":
		return runWrap(ctx, cfg, rest[1:], stdout, stderr)
	case "observe":
		return runObserve(ctx, cfg, rest[1:], stdout, stderr)
	case "stage":
		return runStage(ctx, cfg, rest[1:], stdout, stderr)
	case "outbox":
		return runOutbox(ctx, cfg, rest[1:], stdout, stderr)
	case "approvals":
		return runApprovals(ctx, cfg, rest[1:], stdout)
	case "ring":
		return runRing(ctx, cfg, rest[1:], stdout)
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", rest[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-guard [global flags] <command> [command flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  version              Print aion-guard version")
	fmt.Fprintln(w, "  status               Query boled health, architecture, rings, approvals, connectors, and gate events")
	fmt.Fprintln(w, "  doctor               Run fast preflight diagnostics for TLS, auth role, rings, Gate proxy, connectors, and policy env")
	fmt.Fprintln(w, "  policy check <path>  Validate a boled policy JSON file offline and optionally simulate a host")
	fmt.Fprintln(w, "  events               Fetch or stream Gate proxy audit events")
	fmt.Fprintln(w, "  wrap [flags] -- cmd  Run a subprocess with host credentials scrubbed and phantom keys injected (--session binds an ephemeral Gate proxy session)")
	fmt.Fprintln(w, "  observe              Perform a provenance-tracked connector read via POST /v2/gate/observe (github: pr-diff:owner/repo#42, pr:owner/repo#42, issue:owner/repo#42; webhook: https://...)")
	fmt.Fprintln(w, "  stage                Stage an outbound connector action via POST /v2/gate/stage (github comment/status; webhook https://...; or --payload)")
	fmt.Fprintln(w, "  outbox               Inspect, cancel, or retry staged outbox actions")
	fmt.Fprintln(w, "  approvals            List, approve, or deny live egress approval holds")
	fmt.Fprintln(w, "  ring                 Start local loopback Edge Ring Guard Console (127.0.0.1:49991)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  --remote <url>       boled URL (BOLE_REMOTE)")
	fmt.Fprintln(w, "  --ca-cert <path>     Exclusive CA PEM path for TLS 1.3 (BOLE_CA_CERT)")
	fmt.Fprintln(w, "  --token <token>      Bearer token (BOLE_TOKEN)")
	fmt.Fprintln(w, "  --token-file <path>  Bearer token file (BOLE_TOKEN_FILE)")
	fmt.Fprintln(w, "  --timeout <dur>      HTTP request timeout (e.g. 10s)")
	fmt.Fprintln(w, "  --json               Emit JSON output")
}

func runVersion(cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if cfg.jsonOut {
		return writeJSON(stdout, map[string]string{"version": version})
	}
	fmt.Fprintf(stdout, "aion-guard %s\n", version)
	return nil
}

type statusSummary struct {
	Remote           string                       `json:"remote"`
	Health           *client.HealthResponse       `json:"health"`
	Arch             *client.ArchitectureResponse `json:"architecture"`
	Rings            []client.RingIdentity        `json:"rings"`
	ApprovalsStatus  string                       `json:"approvals_status"`
	Approvals        []client.ApprovalRequest     `json:"approvals,omitempty"`
	ConnectorsStatus string                       `json:"connectors_status"`
	Connectors       *client.ConnectorsResponse   `json:"connectors,omitempty"`
	GateEventsStatus string                       `json:"gate_events_status"`
	GateEvents       *client.GateEventsResponse   `json:"gate_events,omitempty"`
}

func isForbiddenErr(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

func runStatus(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cli, err := cfg.newClient()
	if err != nil {
		return err
	}

	health, err := cli.Health(ctx)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	arch, err := cli.Architecture(ctx)
	if err != nil {
		return fmt.Errorf("architecture: %w", err)
	}
	rings, err := cli.Rings(ctx)
	if err != nil {
		return fmt.Errorf("rings: %w", err)
	}

	summary := statusSummary{
		Remote:           cli.BaseURL(),
		Health:           health,
		Arch:             arch,
		Rings:            rings,
		ApprovalsStatus:  "ok",
		ConnectorsStatus: "ok",
		GateEventsStatus: "ok",
	}

	approvals, err := cli.Approvals(ctx)
	if err != nil {
		if !isForbiddenErr(err) {
			return fmt.Errorf("approvals: %w", err)
		}
		summary.ApprovalsStatus = "admin_required"
	} else {
		summary.Approvals = approvals
	}

	connectors, err := cli.Connectors(ctx, "")
	if err != nil {
		if !isForbiddenErr(err) {
			return fmt.Errorf("connectors: %w", err)
		}
		summary.ConnectorsStatus = "admin_required"
	} else {
		summary.Connectors = connectors
	}

	gateEvents, err := cli.GateEvents(ctx, client.EventQuery{Limit: 10})
	if err != nil {
		if !isForbiddenErr(err) {
			return fmt.Errorf("gate events: %w", err)
		}
		summary.GateEventsStatus = "admin_required"
	} else {
		summary.GateEvents = gateEvents
	}

	if cfg.jsonOut {
		return writeJSON(stdout, summary)
	}

	fmt.Fprintf(stdout, "Remote:        %s\n", summary.Remote)
	fmt.Fprintf(stdout, "Health:        %s (authRequired=%t, sigAlg=%s)\n", health.Status, health.AuthRequired, health.SignatureAlgorithm)
	fmt.Fprintf(stdout, "Daemon:        %s (%s, judgeMode=%s, baseState=%s)\n", arch.Version, arch.OS, arch.JudgeMode, arch.BaseState)
	fmt.Fprintf(stdout, "Drivers:       %s (microVMReady=%t, containerReady=%t)\n", strings.Join(arch.Drivers, ","), arch.MicroVMReady, arch.ContainerReady)
	if arch.GateURL != "" {
		fmt.Fprintf(stdout, "Gate URL:      %s\n", arch.GateURL)
	}
	fmt.Fprintf(stdout, "Paired Rings:  %d\n", len(rings))
	if summary.ApprovalsStatus != "ok" {
		fmt.Fprintf(stdout, "Approvals:     %s (HTTP 403)\n", summary.ApprovalsStatus)
	} else {
		fmt.Fprintf(stdout, "Approvals:     %d pending\n", len(approvals))
	}
	if summary.ConnectorsStatus != "ok" {
		fmt.Fprintf(stdout, "Connectors:    %s (HTTP 403)\n", summary.ConnectorsStatus)
	} else {
		names := make([]string, 0, len(connectors.Connectors))
		for _, c := range connectors.Connectors {
			names = append(names, c.Name)
		}
		fmt.Fprintf(stdout, "Connectors:    %d configured (%s)\n", len(connectors.Connectors), strings.Join(names, ","))
	}
	if summary.GateEventsStatus != "ok" {
		fmt.Fprintf(stdout, "Gate Events:   %s (HTTP 403)\n", summary.GateEventsStatus)
	} else {
		fmt.Fprintf(stdout, "Gate Events:   proxyEnabled=%t, nextSeq=%d, dropped=%d, recent=%d\n",
			gateEvents.ProxyEnabled, gateEvents.NextSeq, gateEvents.Dropped, len(gateEvents.Events))
	}
	return nil
}

type policyCheckOutput struct {
	Path              string                   `json:"path"`
	Valid             bool                     `json:"valid"`
	CheckEnv          bool                     `json:"check_env"`
	AllowHosts        int                      `json:"allow_hosts"`
	InferenceHosts    int                      `json:"inference_hosts"`
	TaintedPaths      int                      `json:"tainted_paths"`
	TaintAllowedHosts int                      `json:"taint_allowed_hosts"`
	Secrets           int                      `json:"secrets"`
	Connectors        int                      `json:"connectors"`
	ConnectorNames    []string                 `json:"connector_names,omitempty"`
	Simulation        *policy.EvaluationResult `json:"simulation,omitempty"`
}

func runPolicy(cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "check" {
		return errors.New("usage: aion-guard policy check <path> [--check-env] [--test-host <host>] [--tainted]")
	}
	checkArgs := args[1:]

	var filePath string
	if len(checkArgs) > 0 && !strings.HasPrefix(checkArgs[0], "-") {
		filePath = checkArgs[0]
		checkArgs = checkArgs[1:]
	}

	var checkEnv bool
	var testHost string
	var tainted bool

	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&filePath, "f", filePath, "policy JSON file path")
	fs.StringVar(&filePath, "file", filePath, "policy JSON file path")
	fs.BoolVar(&checkEnv, "check-env", false, "verify referenced ${ENV_VAR} and env:ENV_VAR variables are set")
	fs.StringVar(&testHost, "test-host", "", "simulate Gate evaluation for target host")
	fs.BoolVar(&tainted, "tainted", false, "simulate a tainted sandbox during --test-host evaluation")

	if err := fs.Parse(checkArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return errors.New("policy check requires a policy file path (<path> or -f/--file)")
	}

	pf, err := policy.LoadPolicyFile(filePath)
	if err != nil {
		return err
	}
	if err := pf.Validate(checkEnv); err != nil {
		return err
	}

	connectorNames := pf.ConnectorNames()
	out := policyCheckOutput{
		Path:              filePath,
		Valid:             true,
		CheckEnv:          checkEnv,
		AllowHosts:        len(pf.AllowHosts),
		InferenceHosts:    len(pf.InferenceHosts),
		TaintedPaths:      len(pf.TaintedPaths),
		TaintAllowedHosts: len(pf.TaintAllowedHosts),
		Secrets:           len(pf.Secrets),
		Connectors:        len(connectorNames),
		ConnectorNames:    connectorNames,
	}
	if strings.TrimSpace(testHost) != "" {
		sim := pf.Evaluate(testHost, tainted)
		out.Simulation = &sim
	}

	if cfg.jsonOut {
		return writeJSON(stdout, out)
	}

	fmt.Fprintf(stdout, "Policy OK: %s (allowHosts=%d, inferenceHosts=%d, taintedPaths=%d, taintAllowedHosts=%d, secrets=%d, connectors=%d)\n",
		out.Path, out.AllowHosts, out.InferenceHosts, out.TaintedPaths, out.TaintAllowedHosts, out.Secrets, out.Connectors)
	if len(out.ConnectorNames) > 0 {
		fmt.Fprintf(stdout, "Connectors: %s\n", strings.Join(out.ConnectorNames, ", "))
	}
	if out.Simulation != nil {
		fmt.Fprintf(stdout, "Simulation: host=%s tainted=%t decision=%s reason=%q\n",
			out.Simulation.Host, out.Simulation.Tainted, out.Simulation.Decision, out.Simulation.Reason)
		for _, ms := range out.Simulation.MatchedSecrets {
			fmt.Fprintf(stdout, "  MatchedSecret: header=%s placeholder=%s\n", ms.Header, ms.Placeholder)
		}
	}
	return nil
}

func runEvents(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	var limit int
	var since uint64
	var boxID string
	var follow bool
	var interval time.Duration

	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.IntVar(&limit, "limit", 50, "maximum number of events to fetch per request")
	fs.Uint64Var(&since, "since", 0, "fetch events starting at sequence number")
	fs.StringVar(&boxID, "box", "", "filter events by box_id")
	fs.BoolVar(&follow, "follow", false, "poll /v2/gate/events continuously")
	fs.DurationVar(&interval, "interval", time.Second, "polling interval for --follow")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if limit <= 0 {
		return errors.New("events: --limit must be greater than 0")
	}
	if interval <= 0 {
		interval = time.Second
	}

	cli, err := cfg.newClient()
	if err != nil {
		return err
	}

	query := client.EventQuery{
		Limit:    limit,
		SinceSeq: since,
		BoxID:    boxID,
	}

	if !follow {
		resp, err := cli.GateEvents(ctx, query)
		if err != nil {
			return err
		}
		if cfg.jsonOut {
			return writeJSON(stdout, resp)
		}
		if len(resp.Events) == 0 {
			fmt.Fprintf(stdout, "No gate events (next_seq=%d, dropped=%d, proxy_enabled=%t)\n",
				resp.NextSeq, resp.Dropped, resp.ProxyEnabled)
			return nil
		}
		for _, ev := range resp.Events {
			printGateEvent(stdout, ev)
		}
		return nil
	}

	for {
		resp, err := cli.GateEvents(ctx, query)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, ev := range resp.Events {
			if cfg.jsonOut {
				if err := writeJSONLine(stdout, ev); err != nil {
					return err
				}
			} else {
				printGateEvent(stdout, ev)
			}
		}
		if resp.NextSeq > query.SinceSeq {
			query.SinceSeq = resp.NextSeq
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func printGateEvent(w io.Writer, ev client.GateEvent) {
	fmt.Fprintf(w, "seq=%d ts=%s box=%s method=%s host=%s taint=%d decision=%s reason=%q\n",
		ev.Seq, ev.Timestamp, ev.BoxID, ev.Method, ev.Host, ev.TaintLevel, ev.Decision, ev.Reason)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeJSONLine(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

type wrapDryRunOutput struct {
	GateURL  string            `json:"gate_url"`
	Stripped []string          `json:"stripped"`
	Injected map[string]string `json:"injected"`
	Command  []string          `json:"command,omitempty"`
}

const previewSessionToken = "preview_ephemeral_token"

func runWrap(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	gateURL := os.Getenv("BOLE_GATE_URL")
	var policyPath string
	var agentToken string
	var agentTokenFile string
	var keepEnv stringSliceFlag
	var placeholderArgs stringSliceFlag
	var dryRun bool
	var sessionFlag bool
	var sessionID string
	var sessionTTL int64
	repoDir := os.Getenv("BOLE_REPO_DIR")

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&gateURL, "gate-url", gateURL, "boled Gate proxy URL (env: BOLE_GATE_URL)")
	fs.StringVar(&policyPath, "policy", "", "optional boled policy JSON path for phantom placeholder derivation")
	fs.StringVar(&agentToken, "agent-token", "", "optional AgentToken to inject as BOLE_TOKEN")
	fs.StringVar(&agentTokenFile, "agent-token-file", "", "optional file containing AgentToken")
	fs.Var(&keepEnv, "keep-env", "environment variable name to preserve from host (repeatable)")
	fs.Var(&placeholderArgs, "placeholder", "explicit phantom override KEY=VALUE (repeatable)")
	fs.BoolVar(&dryRun, "dry-run", false, "print scrubbed/injected environment summary without executing command")
	fs.BoolVar(&sessionFlag, "session", false, "mint an ephemeral per-subprocess Gate proxy session and revoke it on exit")
	fs.StringVar(&sessionID, "session-id", "", "optional explicit Gate session ID (implies --session)")
	fs.Int64Var(&sessionTTL, "session-ttl", 0, "optional Gate session TTL in seconds (implies --session)")
	fs.StringVar(&repoDir, "repo", repoDir, "optional repo_dir bound to the ephemeral Gate session (env: BOLE_REPO_DIR)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if sessionTTL < 0 || sessionTTL > 86400 {
		return errors.New("wrap: --session-ttl must be between 0 and 86400 seconds")
	}
	useSession := sessionFlag || sessionID != "" || sessionTTL != 0

	cmdArgs := fs.Args()
	if !dryRun && len(cmdArgs) == 0 {
		return errors.New("wrap: command is required after -- (unless --dry-run is set)")
	}

	// Local validation must run before any remote session is minted on boled.
	var pf *policy.PolicyFile
	if p := strings.TrimSpace(policyPath); p != "" {
		loaded, err := policy.LoadPolicyFile(p)
		if err != nil {
			return err
		}
		if err := loaded.Validate(false); err != nil {
			return err
		}
		pf = &loaded
	}

	resolvedAgentToken := strings.TrimSpace(agentToken)
	if resolvedAgentToken == "" && strings.TrimSpace(agentTokenFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(agentTokenFile))
		if err != nil {
			return fmt.Errorf("wrap: read agent-token-file: %w", err)
		}
		resolvedAgentToken = strings.TrimSpace(string(b))
		if resolvedAgentToken == "" {
			return fmt.Errorf("wrap: agent-token-file %q is empty", agentTokenFile)
		}
	}

	placeholders := make(map[string]string, len(placeholderArgs))
	for _, item := range placeholderArgs {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return fmt.Errorf("wrap: invalid --placeholder %q (expected KEY=VALUE)", item)
		}
		placeholders[strings.TrimSpace(k)] = v
	}

	var sessionToken string
	var resolvedSessionID string
	var receiptGateURL string

	if useSession && !dryRun {
		if strings.TrimSpace(cfg.remote) == "" {
			return errors.New("wrap: --session requires --remote (or BOLE_REMOTE)")
		}
		cli, err := cfg.newClient()
		if err != nil {
			return fmt.Errorf("wrap: create gate session: %w", err)
		}
		receipt, err := cli.CreateGateSession(ctx, client.GateSessionRequest{
			RepoDir:    strings.TrimSpace(repoDir),
			SessionID:  strings.TrimSpace(sessionID),
			TTLSeconds: sessionTTL,
		})
		if err != nil {
			return fmt.Errorf("wrap: create gate session: %w", err)
		}
		defer func() {
			revokeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, rerr := cli.RevokeGateSession(revokeCtx, receipt.Token); rerr != nil {
				msg := rerr.Error()
				if receipt.Token != "" {
					msg = strings.ReplaceAll(msg, receipt.Token, "[REDACTED]")
				}
				fmt.Fprintf(stderr, "warning: failed to revoke gate session: %s\n", msg)
			}
		}()
		sessionToken = receipt.Token
		resolvedSessionID = receipt.SessionID
		receiptGateURL = strings.TrimSpace(receipt.GateURL)
	}

	if useSession && dryRun {
		sessionToken = previewSessionToken
		resolvedSessionID = strings.TrimSpace(sessionID)
		if resolvedSessionID == "" {
			resolvedSessionID = "wrap-preview"
		}
	}

	if strings.TrimSpace(gateURL) == "" && receiptGateURL != "" {
		gateURL = receiptGateURL
	}
	if strings.TrimSpace(gateURL) == "" && strings.TrimSpace(cfg.remote) != "" {
		cli, err := cfg.newClient()
		if err != nil {
			return fmt.Errorf("wrap: discover gate_url: %w", err)
		}
		arch, err := cli.Architecture(ctx)
		if err != nil {
			return fmt.Errorf("wrap: discover gate_url from /v2/architecture: %w", err)
		}
		gateURL = arch.GateURL
	}

	opts := wrap.Options{
		GateURL:      gateURL,
		Remote:       cfg.remote,
		AgentToken:   resolvedAgentToken,
		SessionID:    resolvedSessionID,
		SessionToken: sessionToken,
		Policy:       pf,
		KeepEnv:      keepEnv,
		Placeholders: placeholders,
		Stdin:        os.Stdin,
		Stdout:       stdout,
		Stderr:       stderr,
	}

	if dryRun {
		_, stripped, injected, err := wrap.BuildEnv(os.Environ(), opts)
		if err != nil {
			return err
		}
		redact := func(v string) string {
			for _, secret := range []string{opts.SessionToken, previewSessionToken} {
				if secret != "" {
					v = strings.ReplaceAll(v, secret, "[REDACTED]")
				}
			}
			return v
		}
		redactedInjected := make(map[string]string, len(injected))
		for k, v := range injected {
			if strings.EqualFold(k, "BOLE_TOKEN") {
				redactedInjected[k] = "[REDACTED]"
				continue
			}
			redactedInjected[k] = redact(v)
		}
		redactedStripped := make([]string, len(stripped))
		for i, s := range stripped {
			redactedStripped[i] = redact(s)
		}
		redactedCommand := make([]string, len(cmdArgs))
		for i, arg := range cmdArgs {
			redactedCommand[i] = redact(arg)
		}
		out := wrapDryRunOutput{
			GateURL:  redact(redactedInjected["BOLE_GATE"]),
			Stripped: redactedStripped,
			Injected: redactedInjected,
			Command:  redactedCommand,
		}
		if cfg.jsonOut {
			return writeJSON(stdout, out)
		}
		fmt.Fprintf(stdout, "Gate URL: %s\n", out.GateURL)
		fmt.Fprintf(stdout, "Stripped (%d): %s\n", len(out.Stripped), strings.Join(out.Stripped, ", "))
		fmt.Fprintf(stdout, "Injected (%d):\n", len(out.Injected))
		keys := make([]string, 0, len(out.Injected))
		for k := range out.Injected {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "  %s=%s\n", k, out.Injected[k])
		}
		if len(out.Command) > 0 {
			fmt.Fprintf(stdout, "Command: %s\n", strings.Join(out.Command, " "))
		}
		return nil
	}

	code, err := wrap.Run(ctx, cmdArgs, opts)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCodeError{code: code}
	}
	return nil
}

func printObserveUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-guard observe --repo <dir> --box <id> --connector <name> --target <target>")
	fmt.Fprintln(w, "  Connectors: git, ssh, email, github (pr-diff:owner/repo#42, pr:owner/repo#42, issue:owner/repo#42), webhook (https://...)")
}

func printStageUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: aion-guard stage --repo <dir> --box <id> --connector <name> --op <op> --target <target> (--payload <json> | --payload-file <path> | convenience flags)")
	fmt.Fprintln(w, "  github comment: --target owner/repo#42 --body \"<comment text>\"")
	fmt.Fprintln(w, "  github status:  --target owner/repo@<40-or-64-hex-sha> --state <success|failure|pending|error> [--context <ctx>] [--description <text>] [--target-url <https://...>]")
	fmt.Fprintln(w, "  webhook:        --op <POST|PUT|PATCH|SEND> --target https://... --body '<json>' [--content-type <type>]")
}

var (
	githubCommentTargetPattern = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)$`)
	githubStatusTargetPattern  = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@((?:[0-9a-fA-F]{40})|(?:[0-9a-fA-F]{64}))$`)
	githubStatusStates         = map[string]bool{
		"success": true,
		"failure": true,
		"pending": true,
		"error":   true,
	}
	webhookStageMethods = map[string]bool{
		"POST":  true,
		"PUT":   true,
		"PATCH": true,
		"SEND":  true,
	}
)

func runObserve(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	var repoDir, boxID, connector, target string

	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory")
	fs.StringVar(&boxID, "box", "", "sandbox box ID")
	fs.StringVar(&connector, "connector", "", "connector name (git, ssh, email, github, webhook)")
	fs.StringVar(&target, "target", "", "connector target (github: pr-diff:owner/repo#42, pr:owner/repo#42, issue:owner/repo#42; webhook: https://...)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printObserveUsage(stdout)
			return nil
		}
		return err
	}
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(boxID) == "" ||
		strings.TrimSpace(connector) == "" || strings.TrimSpace(target) == "" {
		return errors.New("observe: --repo, --box, --connector, and --target are all required")
	}

	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	resp, err := cli.Observe(ctx, client.ObserveRequest{
		RepoDir:   strings.TrimSpace(repoDir),
		BoxID:     strings.TrimSpace(boxID),
		Connector: strings.TrimSpace(connector),
		Target:    strings.TrimSpace(target),
	})
	if err != nil {
		return err
	}
	if cfg.jsonOut {
		return writeJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "Provenance: %s\n", resp.ProvenanceSHA256)
	fmt.Fprintf(stdout, "Taint:      %d\n", resp.TaintWatermark)
	fmt.Fprintf(stdout, "%s\n", resp.Data)
	return nil
}

func runStage(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	var (
		repoDir, boxID, connector, op, target, slotKey, payloadRaw, payloadFile string
		body, contentType, state, context, description, targetURL               string
	)

	fs := flag.NewFlagSet("stage", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory")
	fs.StringVar(&boxID, "box", "", "sandbox box ID")
	fs.StringVar(&connector, "connector", "", "connector name (git, ssh, email, github, webhook)")
	fs.StringVar(&op, "op", "", "connector operation (github: comment, status; webhook: HTTP method)")
	fs.StringVar(&target, "target", "", "connector target (github comment: owner/repo#42; github status: owner/repo@<sha>; webhook: https://...)")
	fs.StringVar(&slotKey, "slot", "", "optional idempotency slot key")
	fs.StringVar(&payloadRaw, "payload", "", "inline JSON payload (mutually exclusive with convenience flags)")
	fs.StringVar(&payloadFile, "payload-file", "", "path to JSON payload file (mutually exclusive with convenience flags)")
	fs.StringVar(&body, "body", "", "github comment text or webhook JSON body (mutually exclusive with --payload/--payload-file)")
	fs.StringVar(&contentType, "content-type", "", "optional webhook content_type value (requires webhook --body)")
	fs.StringVar(&state, "state", "", "github commit status state: success, failure, pending, error")
	fs.StringVar(&context, "context", "", "optional github commit status context")
	fs.StringVar(&description, "description", "", "optional github commit status description")
	fs.StringVar(&targetURL, "target-url", "", "optional github commit status target_url (strict https://)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printStageUsage(stdout)
			return nil
		}
		return err
	}
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(boxID) == "" ||
		strings.TrimSpace(connector) == "" || strings.TrimSpace(op) == "" ||
		strings.TrimSpace(target) == "" {
		return errors.New("stage: --repo, --box, --connector, --op, and --target are required")
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	convenienceFlagNames := []string{"body", "content-type", "state", "context", "description", "target-url"}
	hasConvenience := false
	for _, name := range convenienceFlagNames {
		if setFlags[name] {
			hasConvenience = true
			break
		}
	}
	payloadFlagSet := setFlags["payload"] || setFlags["payload-file"]
	if hasConvenience && payloadFlagSet {
		return errors.New("stage: convenience flags (--body, --content-type, --state, --context, --description, --target-url) cannot be combined with --payload or --payload-file")
	}

	var payloadBytes []byte
	if hasConvenience {
		built, err := buildConvenienceStagePayload(stageConvenienceInput{
			connector:   strings.TrimSpace(connector),
			op:          strings.TrimSpace(op),
			target:      strings.TrimSpace(target),
			body:        body,
			contentType: contentType,
			state:       state,
			context:     context,
			description: description,
			targetURL:   targetURL,
			set:         setFlags,
		})
		if err != nil {
			return err
		}
		payloadBytes = built
	} else {
		hasInlineFlag := setFlags["payload"]
		hasFileFlag := setFlags["payload-file"]
		if hasInlineFlag && hasFileFlag {
			return errors.New("stage: --payload and --payload-file are mutually exclusive")
		}
		if !hasInlineFlag && !hasFileFlag {
			return errors.New("stage: exactly one of --payload or --payload-file is required")
		}

		if hasInlineFlag {
			trimmed := strings.TrimSpace(payloadRaw)
			if trimmed == "" {
				return errors.New("stage: --payload must be valid JSON")
			}
			payloadBytes = []byte(trimmed)
		} else {
			path := strings.TrimSpace(payloadFile)
			if path == "" {
				return errors.New("stage: --payload-file must be a non-empty path")
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("stage: read payload-file: %w", err)
			}
			payloadBytes = b
		}
		if !json.Valid(payloadBytes) {
			return errors.New("stage: payload must be valid JSON")
		}
	}

	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	resp, err := cli.Stage(ctx, client.StageRequest{
		RepoDir:   strings.TrimSpace(repoDir),
		BoxID:     strings.TrimSpace(boxID),
		Connector: strings.TrimSpace(connector),
		Operation: strings.TrimSpace(op),
		Target:    strings.TrimSpace(target),
		SlotKey:   strings.TrimSpace(slotKey),
		Payload:   json.RawMessage(payloadBytes),
	})
	if err != nil {
		return err
	}
	if cfg.jsonOut {
		return writeJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "Staged: id=%s seq=%d status=%s connector=%s op=%s target=%s idempotency=%s\n",
		resp.ID, resp.Seq, resp.Status, resp.Connector, resp.Operation, resp.Target, resp.IdempotencyKey)
	return nil
}

type stageConvenienceInput struct {
	connector   string
	op          string
	target      string
	body        string
	contentType string
	state       string
	context     string
	description string
	targetURL   string
	set         map[string]bool
}

func buildConvenienceStagePayload(in stageConvenienceInput) ([]byte, error) {
	bodySet := in.set["body"]
	contentTypeSet := in.set["content-type"]
	stateSet := in.set["state"]
	contextSet := in.set["context"]
	descriptionSet := in.set["description"]
	targetURLSet := in.set["target-url"]

	if contentTypeSet && in.connector != "webhook" {
		return nil, errors.New("stage: --content-type is valid only for --connector webhook")
	}

	if bodySet {
		switch {
		case in.connector == "github" && in.op == "comment":
			if contentTypeSet || stateSet || contextSet || descriptionSet || targetURLSet {
				return nil, errors.New("stage: --state, --context, --description, --target-url, and --content-type are not valid for github comment")
			}
			repo, err := parseGitHubCommentTarget(in.target)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(in.body) == "" {
				return nil, errors.New("stage: --body must be non-empty for github comment")
			}
			return json.Marshal(struct {
				Repo string `json:"repo"`
				Body string `json:"body"`
			}{Repo: repo, Body: in.body})
		case in.connector == "webhook":
			if stateSet || contextSet || descriptionSet || targetURLSet {
				return nil, errors.New("stage: --state, --context, --description, and --target-url are not valid for webhook")
			}
			if !webhookStageMethods[strings.ToUpper(strings.TrimSpace(in.op))] {
				return nil, fmt.Errorf("stage: webhook --op must be one of POST, PUT, PATCH, SEND (got %q)", in.op)
			}
			if !isStrictHTTPSURL(in.target) {
				return nil, errors.New("stage: webhook --target must be a strict https:// URL")
			}
			rawBody := strings.TrimSpace(in.body)
			if rawBody == "" || rawBody == "null" || !json.Valid([]byte(rawBody)) {
				return nil, errors.New("stage: --body must be valid non-null JSON for webhook")
			}
			ct := strings.TrimSpace(in.contentType)
			if contentTypeSet && !validContentTypeValue(ct) {
				return nil, errors.New("stage: --content-type must be a non-empty value without control characters")
			}
			return json.Marshal(struct {
				URL         string          `json:"url"`
				ContentType string          `json:"content_type,omitempty"`
				Body        json.RawMessage `json:"body"`
			}{URL: in.target, ContentType: ct, Body: json.RawMessage(rawBody)})
		default:
			return nil, fmt.Errorf("stage: --body requires --connector github --op comment or --connector webhook (got connector %q op %q)", in.connector, in.op)
		}
	}

	if stateSet || contextSet || descriptionSet || targetURLSet {
		if in.connector != "github" || in.op != "status" {
			return nil, fmt.Errorf("stage: --state, --context, --description, and --target-url require --connector github --op status (got connector %q op %q)", in.connector, in.op)
		}
		if !stateSet {
			return nil, errors.New("stage: --state is required for github status")
		}
		st := strings.TrimSpace(in.state)
		if !githubStatusStates[st] {
			return nil, errors.New("stage: --state must be one of success, failure, pending, error")
		}
		repo, err := parseGitHubStatusTarget(in.target)
		if err != nil {
			return nil, err
		}
		targetURL := ""
		if targetURLSet {
			if !isStrictHTTPSURL(in.targetURL) {
				return nil, errors.New("stage: --target-url must be a strict https:// URL")
			}
			targetURL = in.targetURL
		}
		return json.Marshal(struct {
			Repo        string `json:"repo"`
			State       string `json:"state"`
			Context     string `json:"context,omitempty"`
			Description string `json:"description,omitempty"`
			TargetURL   string `json:"target_url,omitempty"`
		}{
			Repo:        repo,
			State:       st,
			Context:     in.context,
			Description: in.description,
			TargetURL:   targetURL,
		})
	}

	if contentTypeSet {
		return nil, errors.New("stage: --content-type requires --connector webhook with --body")
	}
	return nil, errors.New("stage: convenience flags require --body or --state")
}

func parseGitHubCommentTarget(target string) (string, error) {
	matches := githubCommentTargetPattern.FindStringSubmatch(target)
	if matches == nil || !validGitHubRepoName(matches[1]) {
		return "", errors.New("stage: github comment --target must match owner/repo#<positive-int>")
	}
	return matches[1], nil
}

func parseGitHubStatusTarget(target string) (string, error) {
	matches := githubStatusTargetPattern.FindStringSubmatch(target)
	if matches == nil || !validGitHubRepoName(matches[1]) {
		return "", errors.New("stage: github status --target must match owner/repo@<40-or-64-hex-sha>")
	}
	return matches[1], nil
}

func validGitHubRepoName(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" {
		return false
	}
	if owner == "." || owner == ".." || name == "." || name == ".." {
		return false
	}
	return true
}

func isStrictHTTPSURL(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f || c == ' ' {
			return false
		}
	}
	if !strings.HasPrefix(raw, "https://") {
		return false
	}
	if strings.Contains(raw, `\`) || strings.ContainsAny(raw, "?#") {
		return false
	}
	lower := strings.ToLower(raw)
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%25", "%00"} {
		if strings.Contains(lower, encoded) {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if strings.Contains(u.Path, "//") {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validContentTypeValue(ct string) bool {
	if ct == "" {
		return false
	}
	for i := 0; i < len(ct); i++ {
		if ct[i] < 0x20 || ct[i] == 0x7f {
			return false
		}
	}
	return true
}

func runOutbox(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aion-guard outbox <list|cancel|retry> [flags]")
	}
	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		return runOutboxList(ctx, cfg, subArgs, stdout)
	case "cancel":
		return runOutboxCancel(ctx, cfg, subArgs, stdout)
	case "retry":
		return runOutboxRetry(ctx, cfg, subArgs, stdout)
	default:
		return fmt.Errorf("outbox: unknown subcommand %q (expected list, cancel, retry)", sub)
	}
}

func runOutboxList(ctx context.Context, cfg globalConfig, args []string, stdout io.Writer) error {
	var repoDir, boxID, status string
	fs := flag.NewFlagSet("outbox list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory")
	fs.StringVar(&boxID, "box", "", "filter by box ID")
	fs.StringVar(&status, "status", "", "filter by status")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(repoDir) == "" {
		return errors.New("outbox list: --repo is required")
	}
	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	resp, err := cli.Outbox(ctx, client.OutboxQuery{
		RepoDir: strings.TrimSpace(repoDir),
		BoxID:   strings.TrimSpace(boxID),
		Status:  strings.TrimSpace(status),
	})
	if err != nil {
		return err
	}
	if cfg.jsonOut {
		return writeJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "Outbox (%s): draft=%d pending=%d attempted=%d unknown=%d acked=%d cancelled=%d\n",
		resp.RepoDir, resp.Counts.Draft, resp.Counts.Pending, resp.Counts.Attempted,
		resp.Counts.Unknown, resp.Counts.Acked, resp.Counts.Cancelled)
	for _, it := range resp.Items {
		fmt.Fprintf(stdout, "  id=%s seq=%d box=%s connector=%s op=%s target=%s status=%s\n",
			it.ID, it.Seq, it.BoxID, it.Connector, it.Operation, it.Target, it.Status)
	}
	if len(resp.ProxyStaged) > 0 {
		fmt.Fprintf(stdout, "Proxy Staged (%d):\n", len(resp.ProxyStaged))
		for _, ps := range resp.ProxyStaged {
			fmt.Fprintf(stdout, "  id=%s box=%s driver=%s method=%s target=%s%s sha256=%s\n",
				ps.ID, ps.BoxID, ps.Driver, ps.Method, ps.TargetHost, ps.TargetPath, ps.PayloadSHA256)
		}
	}
	return nil
}

func runOutboxCancel(ctx context.Context, cfg globalConfig, args []string, stdout io.Writer) error {
	var repoDir, actionID string
	fs := flag.NewFlagSet("outbox cancel", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory")
	fs.StringVar(&actionID, "action", "", "action ID to cancel")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(actionID) == "" {
		return errors.New("outbox cancel: --repo and --action are required")
	}
	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	resp, err := cli.Cancel(ctx, strings.TrimSpace(repoDir), strings.TrimSpace(actionID))
	if err != nil {
		return err
	}
	if cfg.jsonOut {
		return writeJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "Cancelled: action=%s status=%s\n", resp.ActionID, resp.Status)
	return nil
}

func runOutboxRetry(ctx context.Context, cfg globalConfig, args []string, stdout io.Writer) error {
	var repoDir, txID, actionID string
	fs := flag.NewFlagSet("outbox retry", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory")
	fs.StringVar(&txID, "tx", "", "transaction ID to retry")
	fs.StringVar(&actionID, "action", "", "action ID to retry")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(repoDir) == "" {
		return errors.New("outbox retry: --repo is required")
	}
	if strings.TrimSpace(txID) == "" && strings.TrimSpace(actionID) == "" {
		return errors.New("outbox retry: at least one of --tx or --action is required")
	}
	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	res, err := cli.Dispatch(ctx, client.DispatchRequest{
		RepoDir:  strings.TrimSpace(repoDir),
		TxID:     strings.TrimSpace(txID),
		ActionID: strings.TrimSpace(actionID),
	})
	if err != nil {
		return err
	}
	if cfg.jsonOut {
		if err := writeJSON(stdout, res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "Dispatch: tx=%s new_revision=%d new_base=%s receipts=%d errors=%d\n",
			res.TxID, res.NewRevision, res.NewBase, len(res.Receipts), len(res.Errors))
	}
	if len(res.Errors) > 0 {
		return exitCodeError{code: 1, err: fmt.Errorf("outbox retry: %d dispatch error(s)", len(res.Errors))}
	}
	return nil
}

func runApprovals(ctx context.Context, cfg globalConfig, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aion-guard approvals <list|approve|deny> [id] [flags]")
	}
	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("approvals list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		bindGlobalFlags(fs, &cfg)
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		cli, err := cfg.newClient()
		if err != nil {
			return err
		}
		list, err := cli.Approvals(ctx)
		if err != nil {
			return err
		}
		if cfg.jsonOut {
			return writeJSON(stdout, list)
		}
		if len(list) == 0 {
			fmt.Fprintln(stdout, "Approvals: none pending")
			return nil
		}
		fmt.Fprintf(stdout, "Approvals (%d pending):\n", len(list))
		for _, a := range list {
			fmt.Fprintf(stdout, "  id=%s session=%s method=%s target=%s%s reason=%q\n",
				a.ID, a.SessionID, a.Method, a.TargetHost, a.TargetPath, a.Reason)
		}
		return nil

	case "approve", "deny":
		allow := sub == "approve"
		fs := flag.NewFlagSet("approvals "+sub, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		bindGlobalFlags(fs, &cfg)
		if err := fs.Parse(subArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return fmt.Errorf("approvals %s: approval <id> is required", sub)
		}
		id := rest[0]
		if len(rest) > 1 {
			if err := fs.Parse(rest[1:]); err != nil {
				return err
			}
		}
		cli, err := cfg.newClient()
		if err != nil {
			return err
		}
		resp, err := cli.DecideApproval(ctx, id, allow)
		if err != nil {
			return err
		}
		if cfg.jsonOut {
			return writeJSON(stdout, resp)
		}
		verb := "Denied"
		if resp.Allowed {
			verb = "Approved"
		}
		fmt.Fprintf(stdout, "%s: id=%s allowed=%t\n", verb, resp.ID, resp.Allowed)
		return nil

	default:
		return fmt.Errorf("approvals: unknown subcommand %q (expected list, approve, deny)", sub)
	}
}

func runRing(ctx context.Context, cfg globalConfig, args []string, stdout io.Writer) error {
	listenAddr := ringui.DefaultListenAddr
	var repoDir string

	fs := flag.NewFlagSet("ring", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&listenAddr, "listen", listenAddr, "loopback listen address (default 127.0.0.1:49991)")
	fs.StringVar(&repoDir, "repo", "", "default repository directory for outbox/pending")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if err := ringui.ValidateLoopbackListen(listenAddr); err != nil {
		return err
	}
	cli, err := cfg.newClient()
	if err != nil {
		return err
	}
	srv, err := ringui.NewServer(cli, listenAddr, repoDir)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "aion-guard Edge Ring Guard Console listening on http://%s\n", srv.ListenAddr())
	return srv.ListenAndServe(ctx)
}
