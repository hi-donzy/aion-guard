package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/policy"
	"github.com/hi-donzy/aion-guard/internal/wrap"
)

const (
	doctorStatusPass = "PASS"
	doctorStatusWarn = "WARN"
	doctorStatusFail = "FAIL"
	doctorStatusInfo = "INFO"

	doctorGateDialTimeout = 1500 * time.Millisecond
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type doctorReport struct {
	Remote   string        `json:"remote"`
	OK       bool          `json:"ok"`
	Failures int           `json:"failures"`
	Checks   []doctorCheck `json:"checks"`
}

type doctorOptions struct {
	repoDir    string
	policyPath string
	gateURL    string
}

type doctorDeps struct {
	lookupEnv func(string) (string, bool)
	dial      func(network, address string, timeout time.Duration) (net.Conn, error)
}

func defaultDoctorDeps() doctorDeps {
	return doctorDeps{
		lookupEnv: os.LookupEnv,
		dial:      net.DialTimeout,
	}
}

// redactURL strips userinfo credentials, query strings, and fragments from raw.
// Unparseable or host-less inputs return a fixed placeholder without echoing raw.
func redactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "(redacted/invalid URL)"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "(redacted/invalid URL)"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

var doctorURLPattern = regexp.MustCompile(`https?://[^\s"<>]+`)

// sanitizeDoctorText replaces raw URL arguments and any embedded http(s) URLs
// with their redacted forms so credentials and query tokens never reach output.
func sanitizeDoctorText(text string, rawURLs ...string) string {
	for _, raw := range rawURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		text = strings.ReplaceAll(text, trimmed, redactURL(trimmed))
	}
	return doctorURLPattern.ReplaceAllStringFunc(text, func(match string) string {
		trimmed := strings.TrimRight(match, "),.;]")
		suffix := match[len(trimmed):]
		return redactURL(trimmed) + suffix
	})
}

func isUnauthorizedErr(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

func runDoctor(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer) error {
	return runDoctorWithDeps(ctx, cfg, args, stdout, stderr, defaultDoctorDeps())
}

func runDoctorWithDeps(ctx context.Context, cfg globalConfig, args []string, stdout, stderr io.Writer, deps doctorDeps) error {
	if deps.lookupEnv == nil {
		deps.lookupEnv = os.LookupEnv
	}
	if deps.dial == nil {
		deps.dial = net.DialTimeout
	}

	gateURL := os.Getenv("BOLE_GATE_URL")
	var repoDir, policyPath string

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindGlobalFlags(fs, &cfg)
	fs.StringVar(&repoDir, "repo", "", "repository directory for connector probe context")
	fs.StringVar(&policyPath, "policy", "", "optional boled policy JSON path to validate env references")
	fs.StringVar(&gateURL, "gate-url", gateURL, "boled Gate proxy URL (env: BOLE_GATE_URL)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cli, err := cfg.newClient()
	if err != nil {
		report := doctorReport{
			Remote:   redactURL(cfg.remote),
			OK:       false,
			Failures: 1,
			Checks: []doctorCheck{
				{Name: "tls_health", Status: doctorStatusFail, Detail: sanitizeDoctorText(err.Error(), cfg.remote)},
			},
		}
		writeDoctorReport(stdout, cfg.jsonOut, report)
		return exitCodeError{code: 1}
	}

	opts := doctorOptions{
		repoDir:    strings.TrimSpace(repoDir),
		policyPath: strings.TrimSpace(policyPath),
		gateURL:    strings.TrimSpace(gateURL),
	}
	checks := collectDoctorChecks(ctx, cli, opts, deps)
	for i := range checks {
		checks[i].Detail = sanitizeDoctorText(checks[i].Detail, cfg.remote, opts.gateURL)
	}

	failures := 0
	for _, c := range checks {
		if c.Status == doctorStatusFail {
			failures++
		}
	}
	report := doctorReport{
		Remote:   redactURL(cli.BaseURL()),
		OK:       failures == 0,
		Failures: failures,
		Checks:   checks,
	}
	writeDoctorReport(stdout, cfg.jsonOut, report)
	if failures > 0 {
		return exitCodeError{code: 1}
	}
	return nil
}

func writeDoctorReport(w io.Writer, jsonOut bool, report doctorReport) {
	if jsonOut {
		_ = writeJSON(w, report)
		return
	}
	fmt.Fprintf(w, "Doctor: %s\n", report.Remote)
	for _, c := range report.Checks {
		fmt.Fprintf(w, "[%s] %s: %s\n", c.Status, c.Name, c.Detail)
	}
	if report.OK {
		fmt.Fprintf(w, "Result: OK (0 failures, %d checks)\n", len(report.Checks))
	} else {
		fmt.Fprintf(w, "Result: FAILED (%d failure(s), %d checks)\n", report.Failures, len(report.Checks))
	}
}

func collectDoctorChecks(ctx context.Context, cli *client.Client, opts doctorOptions, deps doctorDeps) []doctorCheck {
	checks := make([]doctorCheck, 0, 6)

	// 1. tls_health: pinned TLS 1.3 (or loopback HTTP) + GET /health.
	health, healthErr := cli.Health(ctx)
	if healthErr != nil {
		checks = append(checks, doctorCheck{
			Name:   "tls_health",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("health check failed: %v", healthErr),
		})
	} else {
		scheme := "tls=1.3"
		if strings.HasPrefix(strings.ToLower(cli.BaseURL()), "http://") {
			scheme = "loopback-http"
		}
		checks = append(checks, doctorCheck{
			Name:   "tls_health",
			Status: doctorStatusPass,
			Detail: fmt.Sprintf("%s status=%s authRequired=%t authorityKeyID=%s", scheme, health.Status, health.AuthRequired, health.AuthorityKeyID),
		})
	}

	// 2. auth_token: classify AdminToken vs proposal-only AgentToken.
	var arch *client.ArchitectureResponse
	var connectorsResp *client.ConnectorsResponse
	var connectorErr error
	connectorsProbed := false
	connectorsForbidden := false

	arch, archErr := cli.Architecture(ctx)
	if archErr != nil {
		detail := fmt.Sprintf("architecture request failed: %v", archErr)
		if isUnauthorizedErr(archErr) {
			detail = "unauthorized: invalid or missing token (HTTP 401)"
		}
		checks = append(checks, doctorCheck{Name: "auth_token", Status: doctorStatusFail, Detail: detail})
	} else {
		resp, err := cli.Connectors(ctx, opts.repoDir)
		connectorsProbed = true
		connectorErr = err
		switch {
		case err == nil:
			connectorsResp = resp
			checks = append(checks, doctorCheck{
				Name:   "auth_token",
				Status: doctorStatusPass,
				Detail: "role=admin (architecture HTTP 200; admin connectors probe HTTP 200)",
			})
		case isForbiddenErr(err):
			connectorsForbidden = true
			checks = append(checks, doctorCheck{
				Name:   "auth_token",
				Status: doctorStatusPass,
				Detail: "role=agent (proposal-only AgentToken; /v2/architecture HTTP 200, /v2/gate/connectors HTTP 403)",
			})
		case isUnauthorizedErr(err):
			checks = append(checks, doctorCheck{
				Name:   "auth_token",
				Status: doctorStatusFail,
				Detail: "unauthorized: connectors probe rejected token (HTTP 401)",
			})
		default:
			checks = append(checks, doctorCheck{
				Name:   "auth_token",
				Status: doctorStatusFail,
				Detail: fmt.Sprintf("connectors probe failed: %v", err),
			})
		}
	}

	// 3. rings: paired Edge Rings.
	rings, ringsErr := cli.Rings(ctx)
	switch {
	case ringsErr != nil:
		checks = append(checks, doctorCheck{
			Name:   "rings",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("rings request failed: %v", ringsErr),
		})
	case len(rings) == 0:
		checks = append(checks, doctorCheck{
			Name:   "rings",
			Status: doctorStatusWarn,
			Detail: "0 paired rings enrolled; pair an Edge Ring before Ring Seal",
		})
	default:
		ids := make([]string, 0, len(rings))
		for _, r := range rings {
			ids = append(ids, r.RingID)
		}
		checks = append(checks, doctorCheck{
			Name:   "rings",
			Status: doctorStatusPass,
			Detail: fmt.Sprintf("%d paired ring(s): %s", len(rings), strings.Join(ids, ", ")),
		})
	}

	// 4. gate_proxy: resolve, validate, and TCP-dial the Gate proxy.
	gateURL := strings.TrimSpace(opts.gateURL)
	if gateURL == "" && arch != nil {
		gateURL = strings.TrimSpace(arch.GateURL)
	}
	if gateURL == "" {
		checks = append(checks, doctorCheck{
			Name:   "gate_proxy",
			Status: doctorStatusWarn,
			Detail: "gate URL not configured (--gate-url, BOLE_GATE_URL, or /v2/architecture gate_url)",
		})
	} else {
		// Strip query/fragment (which may carry tokens) before validating; the
		// wrap gate URL contract forbids them and dialing only needs scheme/host.
		validateURL := gateURL
		if u, perr := url.Parse(gateURL); perr == nil {
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			validateURL = u.String()
		}
		normalized, err := wrap.ValidateGateURL(validateURL)
		if err != nil {
			checks = append(checks, doctorCheck{
				Name:   "gate_proxy",
				Status: doctorStatusFail,
				Detail: fmt.Sprintf("invalid gate URL: %s", sanitizeDoctorText(err.Error(), gateURL)),
			})
		} else {
			checks = append(checks, dialGateProxy(normalized, deps.dial))
		}
	}

	// 5. connectors: admin summary or agent INFO.
	switch {
	case connectorsResp != nil:
		checks = append(checks, doctorCheck{
			Name:   "connectors",
			Status: doctorStatusPass,
			Detail: summarizeConnectors(connectorsResp),
		})
	case connectorsForbidden:
		checks = append(checks, doctorCheck{
			Name:   "connectors",
			Status: doctorStatusInfo,
			Detail: "admin token required to inspect host connectors",
		})
	case connectorsProbed && connectorErr != nil:
		checks = append(checks, doctorCheck{
			Name:   "connectors",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("connectors probe failed: %v", connectorErr),
		})
	default:
		checks = append(checks, doctorCheck{
			Name:   "connectors",
			Status: doctorStatusInfo,
			Detail: "connectors not inspected: /v2/architecture check failed",
		})
	}

	// 6. policy_env: optional policy.json environment reference check.
	if opts.policyPath != "" {
		checks = append(checks, checkPolicyEnv(opts.policyPath, deps.lookupEnv))
	}

	return checks
}

func dialGateProxy(normalizedURL string, dial func(network, address string, timeout time.Duration) (net.Conn, error)) doctorCheck {
	u, err := url.Parse(normalizedURL)
	if err != nil || u.Hostname() == "" {
		return doctorCheck{
			Name:   "gate_proxy",
			Status: doctorStatusFail,
			Detail: "invalid gate URL: missing host",
		}
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	conn, err := dial("tcp", addr, doctorGateDialTimeout)
	if err != nil {
		return doctorCheck{
			Name:   "gate_proxy",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("gate proxy unreachable at %s: %v", addr, err),
		}
	}
	_ = conn.Close()
	return doctorCheck{
		Name:   "gate_proxy",
		Status: doctorStatusPass,
		Detail: fmt.Sprintf("gate proxy reachable at %s (%s)", addr, redactURL(normalizedURL)),
	}
}

func summarizeConnectors(resp *client.ConnectorsResponse) string {
	if len(resp.Connectors) == 0 {
		return "0 connectors registered"
	}
	parts := make([]string, 0, len(resp.Connectors))
	for _, c := range resp.Connectors {
		parts = append(parts, fmt.Sprintf("%s(credentials=%t,allowed_targets=%d)", c.Name, c.HasCredentials, len(c.AllowedTargets)))
	}
	return fmt.Sprintf("%d connector(s): %s", len(resp.Connectors), strings.Join(parts, ", "))
}

func checkPolicyEnv(policyPath string, lookupEnv func(string) (string, bool)) doctorCheck {
	pf, err := policy.LoadPolicyFile(policyPath)
	if err != nil {
		return doctorCheck{
			Name:   "policy_env",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("policy load failed: %v", err),
		}
	}
	if err := pf.Validate(false); err != nil {
		return doctorCheck{
			Name:   "policy_env",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("policy validation failed: %v", err),
		}
	}

	refs := extractPolicyEnvRefs(pf)
	if len(refs) == 0 {
		return doctorCheck{
			Name:   "policy_env",
			Status: doctorStatusPass,
			Detail: "no environment variable references in policy",
		}
	}
	missing := make([]string, 0)
	for _, name := range refs {
		val, ok := lookupEnv(name)
		if !ok || strings.TrimSpace(val) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return doctorCheck{
			Name:   "policy_env",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("missing environment variable(s): %s", strings.Join(missing, ", ")),
		}
	}
	return doctorCheck{
		Name:   "policy_env",
		Status: doctorStatusPass,
		Detail: fmt.Sprintf("all %d referenced environment variable(s) are set", len(refs)),
	}
}

func extractPolicyEnvRefs(pf policy.PolicyFile) []string {
	seen := make(map[string]bool)
	addValue := func(raw string) {
		if strings.HasPrefix(raw, "env:") {
			if name := strings.TrimSpace(strings.TrimPrefix(raw, "env:")); name != "" {
				seen[name] = true
			}
			return
		}
		for i := 0; i < len(raw); {
			if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
				end := strings.IndexByte(raw[i+2:], '}')
				if end < 0 {
					return
				}
				if name := strings.TrimSpace(raw[i+2 : i+2+end]); name != "" {
					seen[name] = true
				}
				i += 2 + end + 1
				continue
			}
			i++
		}
	}

	for _, s := range pf.Secrets {
		addValue(s.RealValue)
	}
	if pf.Connectors != nil {
		if pf.Connectors.Git != nil {
			addValue(pf.Connectors.Git.Token)
		}
		if pf.Connectors.Email != nil {
			addValue(pf.Connectors.Email.Password)
		}
		if pf.Connectors.GitHub != nil {
			addValue(pf.Connectors.GitHub.Token)
		}
		if pf.Connectors.Webhook != nil {
			addValue(pf.Connectors.Webhook.Secret)
			addValue(pf.Connectors.Webhook.AuthToken)
		}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
