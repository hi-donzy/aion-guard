package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/hi-donzy/aion-guard/internal/client"
	"github.com/hi-donzy/aion-guard/internal/policy"
)

const (
	defaultPhantomAnthropic  = "PHANTOM_ANTHROPIC_KEY"
	defaultPhantomOpenAI     = "PHANTOM_OPENAI_KEY"
	defaultPhantomDeepSeek   = "PHANTOM_DEEPSEEK_KEY"
	defaultPhantomGemini     = "PHANTOM_GEMINI_KEY"
	defaultPhantomOpenRouter = "PHANTOM_OPENROUTER_KEY"
)

var exactStripVars = map[string]bool{
	"ANTHROPIC_API_KEY":     true,
	"OPENAI_API_KEY":        true,
	"GEMINI_API_KEY":        true,
	"DEEPSEEK_API_KEY":      true,
	"OPENROUTER_API_KEY":    true,
	"GOOGLE_API_KEY":        true,
	"GITHUB_TOKEN":          true,
	"GH_TOKEN":              true,
	"GITLAB_TOKEN":          true,
	"AWS_ACCESS_KEY_ID":     true,
	"AWS_SECRET_ACCESS_KEY": true,
	"AWS_SESSION_TOKEN":     true,
	"SSH_AUTH_SOCK":         true,
	"SSH_AGENT_PID":         true,
	"SMTP_PASSWORD":         true,
	"BOLE_TOKEN":            true,
	"BOLE_ADMIN_TOKEN":      true,
	"BOLE_AGENT_TOKEN":      true,
	"BOLE_SESSION_ID":       true,
	"BOLE_BOX_ID":           true,
}

var stripSuffixes = []string{
	"_API_KEY",
	"_SECRET_KEY",
	"_ACCESS_TOKEN",
	"_PRIVATE_KEY",
	"_PASSWORD",
	"_TOKEN",
	"_SECRET",
}

var inferenceHostToEnvVars = map[string][]string{
	"api.anthropic.com":                 {"ANTHROPIC_API_KEY"},
	"api.openai.com":                    {"OPENAI_API_KEY"},
	"api.deepseek.com":                  {"DEEPSEEK_API_KEY"},
	"generativelanguage.googleapis.com": {"GEMINI_API_KEY", "GOOGLE_API_KEY"},
	"openrouter.ai":                     {"OPENROUTER_API_KEY"},
}

// Options configures zero-key environment scrubbing, phantom injection, and subprocess execution.
type Options struct {
	GateURL      string
	Remote       string
	AgentToken   string
	SessionID    string
	SessionToken string
	Policy       *policy.PolicyFile
	KeepEnv      []string
	Placeholders map[string]string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// ValidateSessionToken rejects ephemeral Gate session tokens that are empty, too long,
// or contain whitespace, control bytes, or URL/userinfo/path delimiters.
func ValidateSessionToken(tok string) error {
	if tok == "" {
		return errors.New("wrap: gate session token is required")
	}
	if len(tok) > 256 {
		return errors.New("wrap: gate session token exceeds 256 bytes")
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if b <= 0x20 || b >= 0x7f {
			return errors.New("wrap: gate session token contains whitespace or control characters")
		}
		if strings.IndexByte(`/\@?#%:`, b) >= 0 {
			return fmt.Errorf("wrap: gate session token contains forbidden character %q", b)
		}
	}
	return nil
}

func validateSessionID(id string) error {
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b <= 0x20 || b >= 0x7f {
			return errors.New("wrap: gate session ID contains whitespace or control characters")
		}
	}
	return nil
}

// ValidateGateURL validates that gateURL is https:// or loopback http:// with a non-empty host.
func ValidateGateURL(gateURL string) (string, error) {
	raw := strings.TrimSpace(gateURL)
	if raw == "" {
		return "", errors.New("wrap: gate URL is required (--gate-url, BOLE_GATE_URL, or /v2/architecture gate_url)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("wrap: invalid gate URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("wrap: gate URL must include a host")
	}
	if u.User != nil {
		return "", errors.New("wrap: gate URL must not contain userinfo credentials")
	}
	if strings.ContainsAny(raw, "?#") || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("wrap: gate URL must not contain a query string or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !client.IsLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("wrap: plaintext http:// gate URL is forbidden for non-loopback host %q", u.Hostname())
		}
	default:
		return "", fmt.Errorf("wrap: unsupported gate URL scheme %q (must be http or https)", u.Scheme)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// BuildEnv scrubs host credential variables from baseEnv and injects Gate proxy + phantom variables.
func BuildEnv(baseEnv []string, opts Options) (env []string, stripped []string, injected map[string]string, err error) {
	gateURL, err := ValidateGateURL(opts.GateURL)
	if err != nil {
		return nil, nil, nil, err
	}

	keepSet := make(map[string]bool, len(opts.KeepEnv))
	for _, k := range opts.KeepEnv {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			keepSet[strings.ToUpper(trimmed)] = true
		}
	}

	injected = map[string]string{
		"HTTP_PROXY":             gateURL,
		"HTTPS_PROXY":            gateURL,
		"http_proxy":             gateURL,
		"https_proxy":            gateURL,
		"NO_PROXY":               "127.0.0.1,localhost,::1",
		"no_proxy":               "127.0.0.1,localhost,::1",
		"BOLE_GATE":              gateURL,
		"ANTHROPIC_BASE_URL":     gateURL,
		"OPENAI_BASE_URL":        gateURL,
		"DEEPSEEK_BASE_URL":      gateURL,
		"GEMINI_BASE_URL":        gateURL,
		"GOOGLE_GEMINI_BASE_URL": gateURL,
		"OPENROUTER_BASE_URL":    gateURL,
		"ANTHROPIC_API_KEY":      defaultPhantomAnthropic,
		"OPENAI_API_KEY":         defaultPhantomOpenAI,
		"DEEPSEEK_API_KEY":       defaultPhantomDeepSeek,
		"GEMINI_API_KEY":         defaultPhantomGemini,
		"GOOGLE_API_KEY":         defaultPhantomGemini,
		"OPENROUTER_API_KEY":     defaultPhantomOpenRouter,
	}

	if opts.SessionToken != "" {
		tok := opts.SessionToken
		if err := ValidateSessionToken(tok); err != nil {
			return nil, nil, nil, err
		}
		u, err := url.Parse(gateURL)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("wrap: invalid gate URL: %w", err)
		}
		if u.Path != "" && u.Path != "/" {
			return nil, nil, nil, fmt.Errorf("wrap: gate URL path %q is not allowed with an ephemeral session (must be root)", u.Path)
		}
		proxyURL := (&url.URL{
			Scheme: u.Scheme,
			User:   url.UserPassword("bole", tok),
			Host:   u.Host,
		}).String()
		scopedBase := u.Scheme + "://" + u.Host + "/box/" + tok

		injected["HTTP_PROXY"] = proxyURL
		injected["HTTPS_PROXY"] = proxyURL
		injected["http_proxy"] = proxyURL
		injected["https_proxy"] = proxyURL
		injected["BOLE_GATE"] = scopedBase
		injected["ANTHROPIC_BASE_URL"] = scopedBase + "/https/api.anthropic.com"
		injected["OPENAI_BASE_URL"] = scopedBase + "/https/api.openai.com/v1"
		injected["DEEPSEEK_BASE_URL"] = scopedBase + "/https/api.deepseek.com/v1"
		injected["GEMINI_BASE_URL"] = scopedBase + "/https/generativelanguage.googleapis.com"
		injected["GOOGLE_GEMINI_BASE_URL"] = scopedBase + "/https/generativelanguage.googleapis.com"
		injected["OPENROUTER_BASE_URL"] = scopedBase + "/https/openrouter.ai/api/v1"

		if sid := strings.TrimSpace(opts.SessionID); sid != "" {
			if err := validateSessionID(sid); err != nil {
				return nil, nil, nil, err
			}
			injected["BOLE_SESSION_ID"] = sid
			injected["BOLE_BOX_ID"] = sid
		}
	}

	if opts.Policy != nil {
		for _, s := range opts.Policy.Secrets {
			if envVar := strings.TrimSpace(s.EnvVar); envVar != "" && policy.IsReservedEnvVar(envVar) {
				return nil, nil, nil, fmt.Errorf("wrap: policy envVar %q is reserved and cannot be overridden", envVar)
			}
		}
		for _, s := range opts.Policy.Secrets {
			placeholder := strings.TrimSpace(s.Placeholder)
			if placeholder == "" {
				continue
			}
			hostMatched := false
			for _, host := range s.AllowedHosts {
				normHost := normalizeHost(host)
				if envKeys, ok := inferenceHostToEnvVars[normHost]; ok {
					for _, envKey := range envKeys {
						injected[envKey] = placeholder
					}
					hostMatched = true
				}
			}
			envVar := strings.TrimSpace(s.EnvVar)
			if envVar != "" {
				if policy.ValidEnvVarName(envVar) {
					injected[envVar] = placeholder
				}
				continue
			}
			if !hostMatched && strings.EqualFold(strings.TrimSpace(s.Header), "x-goog-api-key") {
				injected["GEMINI_API_KEY"] = placeholder
			}
		}
	}

	for k, v := range opts.Placeholders {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		injected[key] = v
	}

	if tok := strings.TrimSpace(opts.AgentToken); tok != "" {
		injected["BOLE_TOKEN"] = tok
	}
	if rem := strings.TrimSpace(opts.Remote); rem != "" {
		injected["BOLE_REMOTE"] = rem
	}

	injectedUpper := make(map[string]bool, len(injected))
	for k := range injected {
		injectedUpper[strings.ToUpper(k)] = true
	}

	strippedSet := make(map[string]bool)
	for _, entry := range baseEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upperKey := strings.ToUpper(key)
		if shouldStripKey(upperKey) && !keepSet[upperKey] {
			strippedSet[key] = true
			continue
		}
		if injectedUpper[upperKey] {
			continue
		}
		env = append(env, entry)
	}

	stripped = make([]string, 0, len(strippedSet))
	for k := range strippedSet {
		stripped = append(stripped, k)
	}
	sort.Strings(stripped)

	injectedKeys := make([]string, 0, len(injected))
	for k := range injected {
		injectedKeys = append(injectedKeys, k)
	}
	sort.Strings(injectedKeys)
	for _, k := range injectedKeys {
		env = append(env, k+"="+injected[k])
	}

	return env, stripped, injected, nil
}

// Run executes cmdArgs with a scrubbed, phantom-injected environment and returns the child exit code.
func Run(ctx context.Context, cmdArgs []string, opts Options) (int, error) {
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return 1, errors.New("wrap: command is required after --")
	}

	env, _, _, err := BuildEnv(os.Environ(), opts)
	if err != nil {
		return 1, err
	}

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func shouldStripKey(upperKey string) bool {
	if exactStripVars[upperKey] {
		return true
	}
	for _, suffix := range stripSuffixes {
		if strings.HasSuffix(upperKey, suffix) {
			return true
		}
	}
	return false
}

func normalizeHost(raw string) string {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if host, _, ok := strings.Cut(trimmed, ":"); ok && !strings.Contains(host, "]") {
		trimmed = host
	}
	return strings.Trim(trimmed, "[]")
}
