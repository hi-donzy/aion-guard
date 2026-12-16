package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/policy"
)

const version = "0.1.0"

type globalConfig struct {
	remote    string
	caCert    string
	token     string
	tokenFile string
	jsonOut   bool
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
}

func (g globalConfig) newClient() (*client.Client, error) {
	return client.New(client.Config{
		Remote:     g.remote,
		CACertPath: g.caCert,
		Token:      g.token,
		TokenFile:  g.tokenFile,
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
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
		return errors.New("subcommand is required (version, status, policy, events)")
	}

	switch rest[0] {
	case "version":
		return runVersion(cfg, rest[1:], stdout, stderr)
	case "status":
		return runStatus(ctx, cfg, rest[1:], stdout, stderr)
	case "policy":
		return runPolicy(cfg, rest[1:], stdout, stderr)
	case "events":
		return runEvents(ctx, cfg, rest[1:], stdout, stderr)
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
	fmt.Fprintln(w, "  status               Query boled health, architecture, rings, approvals, and gate events")
	fmt.Fprintln(w, "  policy check <path>  Validate a boled policy JSON file offline and optionally simulate a host")
	fmt.Fprintln(w, "  events               Fetch or stream Gate proxy audit events")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  --remote <url>       boled URL (BOLE_REMOTE)")
	fmt.Fprintln(w, "  --ca-cert <path>     Exclusive CA PEM path for TLS 1.3 (BOLE_CA_CERT)")
	fmt.Fprintln(w, "  --token <token>      Bearer token (BOLE_TOKEN)")
	fmt.Fprintln(w, "  --token-file <path>  Bearer token file (BOLE_TOKEN_FILE)")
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

	out := policyCheckOutput{
		Path:              filePath,
		Valid:             true,
		CheckEnv:          checkEnv,
		AllowHosts:        len(pf.AllowHosts),
		InferenceHosts:    len(pf.InferenceHosts),
		TaintedPaths:      len(pf.TaintedPaths),
		TaintAllowedHosts: len(pf.TaintAllowedHosts),
		Secrets:           len(pf.Secrets),
	}
	if strings.TrimSpace(testHost) != "" {
		sim := pf.Evaluate(testHost, tainted)
		out.Simulation = &sim
	}

	if cfg.jsonOut {
		return writeJSON(stdout, out)
	}

	fmt.Fprintf(stdout, "Policy OK: %s (allowHosts=%d, inferenceHosts=%d, taintedPaths=%d, taintAllowedHosts=%d, secrets=%d)\n",
		out.Path, out.AllowHosts, out.InferenceHosts, out.TaintedPaths, out.TaintAllowedHosts, out.Secrets)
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
