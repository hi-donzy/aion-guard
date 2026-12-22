package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// Decision represents the Gate proxy's simulated egress decision for a target host.
type Decision string

const (
	DecisionAllow         Decision = "ALLOW"
	DecisionPhantomInject Decision = "PHANTOM_INJECT"
	DecisionTaintBlock    Decision = "TAINT_BLOCK"
	DecisionHostDeny      Decision = "HOST_DENY"
	DecisionApprovalHold  Decision = "APPROVAL_HOLD"
)

// PolicyFile is the host-side zero-trust egress, secret, and taint-disclosure policy.
// Real values support ${ENV_VAR} and env:ENV_VAR references so raw keys are not stored in plaintext JSON.
type PolicyFile struct {
	AllowHosts        []string           `json:"allowHosts"`
	InferenceHosts    []string           `json:"inferenceHosts"`
	TaintedPaths      []string           `json:"taintedPaths,omitempty"`
	TaintAllowedHosts []string           `json:"taintAllowedHosts,omitempty"`
	Secrets           []PolicySecretItem `json:"secrets"`
	Connectors        *PolicyConnectors  `json:"connectors,omitempty"`
}

// PolicyConnectors defines optional declarative host-vault egress connectors.
type PolicyConnectors struct {
	Git   *PolicyGitConnector   `json:"git,omitempty"`
	SSH   *PolicySSHConnector   `json:"ssh,omitempty"`
	Email *PolicyEmailConnector `json:"email,omitempty"`
}

// PolicyGitConnector configures the Gate git connector.
type PolicyGitConnector struct {
	AllowedRemotes  []string `json:"allowed_remotes,omitempty"`
	AllowedBranches []string `json:"allowed_branches,omitempty"`
	Token           string   `json:"token,omitempty"`
	SSHIdentityFile string   `json:"ssh_identity_file,omitempty"`
	AuthorName      string   `json:"author_name,omitempty"`
	AuthorEmail     string   `json:"author_email,omitempty"`
	PublicRepo      bool     `json:"public_repo,omitempty"`
	DefaultTaint    int      `json:"default_taint,omitempty"`
}

// PolicySSHConnector configures the Gate SSH connector.
type PolicySSHConnector struct {
	IdentityFile     string   `json:"identity_file,omitempty"`
	DefaultUser      string   `json:"default_user,omitempty"`
	AllowedHosts     []string `json:"allowed_hosts,omitempty"`
	ReadOnlyPrefixes []string `json:"read_only_prefixes,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
}

// PolicyEmailConnector configures the Gate email/SMTP connector.
type PolicyEmailConnector struct {
	SMTPHost          string   `json:"smtp_host,omitempty"`
	SMTPPort          int      `json:"smtp_port,omitempty"`
	Username          string   `json:"username,omitempty"`
	Password          string   `json:"password,omitempty"`
	From              string   `json:"from,omitempty"`
	UseTLS            bool     `json:"use_tls,omitempty"`
	AllowedRecipients []string `json:"allowed_recipients,omitempty"`
	MailboxDir        string   `json:"mailbox_dir,omitempty"`
	SensitiveKeywords []string `json:"sensitive_keywords,omitempty"`
}

// ConnectorNames returns the names of configured connectors in deterministic order.
func (p PolicyFile) ConnectorNames() []string {
	if p.Connectors == nil {
		return nil
	}
	var names []string
	if p.Connectors.Git != nil {
		names = append(names, "git")
	}
	if p.Connectors.SSH != nil {
		names = append(names, "ssh")
	}
	if p.Connectors.Email != nil {
		names = append(names, "email")
	}
	return names
}

// PolicySecretItem defines one phantom placeholder -> real secret mapping scoped to specific hosts.
// EnvVar optionally names the sandbox environment variable that receives Placeholder.
type PolicySecretItem struct {
	Header       string   `json:"header"`
	Placeholder  string   `json:"placeholder"`
	RealValue    string   `json:"realValue"`
	AllowedHosts []string `json:"allowedHosts"`
	EnvVar       string   `json:"envVar,omitempty"`
}

// MatchedSecret identifies a secret rule matched for a host without ever exposing its realValue.
type MatchedSecret struct {
	Header      string `json:"header"`
	Placeholder string `json:"placeholder"`
}

// EvaluationResult is the redacted output of a Gate policy dry-run simulation.
type EvaluationResult struct {
	Host           string          `json:"host"`
	Tainted        bool            `json:"tainted"`
	Decision       Decision        `json:"decision"`
	Reason         string          `json:"reason"`
	MatchedSecrets []MatchedSecret `json:"matched_secrets,omitempty"`
}

// LoadPolicyFile strictly reads and decodes a boled policy JSON file.
// Unknown fields, empty/null payloads, and trailing JSON tokens fail closed.
func LoadPolicyFile(path string) (PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PolicyFile{}, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: empty or null JSON object", path)
	}
	var pf PolicyFile
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return PolicyFile{}, fmt.Errorf("parse policy file %s: unexpected trailing JSON data", path)
	}
	return pf, nil
}

// Validate checks all policy secret items for required fields, non-empty allowedHosts,
// and valid ${ENV_VAR} / env:ENV_VAR references. When checkEnv is true, referenced environment
// variables must be set and non-empty. Raw secret values are never included in errors.
func (p PolicyFile) Validate(checkEnv bool) error {
	for i, s := range p.Secrets {
		header := strings.TrimSpace(s.Header)
		if header == "" {
			return fmt.Errorf("policy secret[%d]: header is required", i)
		}
		if strings.TrimSpace(s.Placeholder) == "" {
			return fmt.Errorf("policy secret[%d] (%s): placeholder is required", i, header)
		}
		if len(normalizeHostSet(s.AllowedHosts)) == 0 {
			return fmt.Errorf("policy secret[%d] (%s): allowedHosts must be non-empty", i, header)
		}
		if s.EnvVar != "" && !ValidEnvVarName(s.EnvVar) {
			return fmt.Errorf("policy secret[%d] (%s): invalid envVar %q (must match [A-Za-z_][A-Za-z0-9_]*)", i, header, s.EnvVar)
		}
		if s.EnvVar != "" && IsReservedEnvVar(s.EnvVar) {
			return fmt.Errorf("policy secret[%d] (%s): envVar %q is reserved and cannot be overridden by policy", i, header, s.EnvVar)
		}
		if err := validateSecretValue(s.RealValue, checkEnv); err != nil {
			return fmt.Errorf("policy secret[%d] (%s): %w", i, header, err)
		}
	}
	if err := p.validateConnectors(checkEnv); err != nil {
		return err
	}
	return nil
}

func (p PolicyFile) validateConnectors(checkEnv bool) error {
	if p.Connectors == nil {
		return nil
	}
	if g := p.Connectors.Git; g != nil {
		if !hasNonEmptyEntry(g.AllowedRemotes) {
			return fmt.Errorf("policy connectors.git: allowed_remotes must be non-empty")
		}
		if g.DefaultTaint < 0 {
			return fmt.Errorf("policy connectors.git: default_taint must be >= 0")
		}
		if strings.TrimSpace(g.Token) != "" {
			if err := validateSecretValue(g.Token, checkEnv); err != nil {
				return fmt.Errorf("policy connectors.git.token: %w", err)
			}
		}
		if strings.TrimSpace(g.SSHIdentityFile) != "" {
			if err := validateSecretValue(g.SSHIdentityFile, checkEnv); err != nil {
				return fmt.Errorf("policy connectors.git.ssh_identity_file: %w", err)
			}
		}
	}
	if s := p.Connectors.SSH; s != nil {
		if len(normalizeHostSet(s.AllowedHosts)) == 0 {
			return fmt.Errorf("policy connectors.ssh: allowed_hosts must be non-empty")
		}
		if s.TimeoutSeconds < 0 {
			return fmt.Errorf("policy connectors.ssh: timeout_seconds must be >= 0")
		}
		if strings.TrimSpace(s.IdentityFile) != "" {
			if err := validateSecretValue(s.IdentityFile, checkEnv); err != nil {
				return fmt.Errorf("policy connectors.ssh.identity_file: %w", err)
			}
		}
	}
	if e := p.Connectors.Email; e != nil {
		if strings.TrimSpace(e.SMTPHost) == "" {
			return fmt.Errorf("policy connectors.email: smtp_host is required")
		}
		if e.SMTPPort < 1 || e.SMTPPort > 65535 {
			return fmt.Errorf("policy connectors.email: smtp_port must be between 1 and 65535")
		}
		if strings.TrimSpace(e.From) == "" {
			return fmt.Errorf("policy connectors.email: from is required")
		}
		if !hasNonEmptyEntry(e.AllowedRecipients) {
			return fmt.Errorf("policy connectors.email: allowed_recipients must be non-empty")
		}
		if strings.TrimSpace(e.Password) != "" {
			if err := validateSecretValue(e.Password, checkEnv); err != nil {
				return fmt.Errorf("policy connectors.email.password: %w", err)
			}
		}
	}
	return nil
}

var reservedEnvVars = map[string]bool{
	"HTTP_PROXY":            true,
	"HTTPS_PROXY":           true,
	"NO_PROXY":              true,
	"ALL_PROXY":             true,
	"BOLE_GATE":             true,
	"BOLE_GATE_URL":         true,
	"BOLE_REMOTE":           true,
	"BOLE_TOKEN":            true,
	"BOLE_TOKEN_FILE":       true,
	"BOLE_CA_CERT":          true,
	"BOLE_ADMIN_TOKEN":      true,
	"BOLE_AGENT_TOKEN":      true,
	"PATH":                  true,
	"LD_PRELOAD":            true,
	"LD_LIBRARY_PATH":       true,
	"DYLD_INSERT_LIBRARIES": true,
	"HOME":                  true,
	"USER":                  true,
	"SHELL":                 true,
}

// IsReservedEnvVar reports whether name is a reserved proxy, Gate control, or
// process environment variable that a policy secret envVar must never target.
func IsReservedEnvVar(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	if reservedEnvVars[upper] {
		return true
	}
	return strings.HasSuffix(upper, "_BASE_URL")
}

// ValidEnvVarName reports whether name is a valid POSIX-style environment variable identifier.
func ValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func hasNonEmptyEntry(items []string) bool {
	for _, item := range items {
		if strings.TrimSpace(item) != "" {
			return true
		}
	}
	return false
}

func validateSecretValue(raw string, checkEnv bool) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("realValue is empty")
	}
	if strings.HasPrefix(raw, "env:") {
		varName := strings.TrimSpace(strings.TrimPrefix(raw, "env:"))
		if varName == "" {
			return fmt.Errorf("empty env: variable reference")
		}
		if checkEnv {
			val, ok := os.LookupEnv(varName)
			if !ok || strings.TrimSpace(val) == "" {
				return fmt.Errorf("environment variable %q is unset or empty", varName)
			}
		}
		return nil
	}

	for i := 0; i < len(raw); {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				return fmt.Errorf("unterminated ${...} environment reference")
			}
			varName := strings.TrimSpace(raw[i+2 : i+2+end])
			if varName == "" {
				return fmt.Errorf("empty ${} environment reference")
			}
			if checkEnv {
				val, ok := os.LookupEnv(varName)
				if !ok || strings.TrimSpace(val) == "" {
					return fmt.Errorf("unresolved environment variable %q", varName)
				}
			}
			i += 2 + end + 1
			continue
		}
		i++
	}
	return nil
}

// Evaluate simulates boled's Gate proxy host and taint evaluation for a target host.
// It never inspects or returns raw realValue secrets.
func (p PolicyFile) Evaluate(host string, tainted bool) EvaluationResult {
	h := normalizeHost(host)
	if h == "" {
		return EvaluationResult{
			Host:     h,
			Tainted:  tainted,
			Decision: DecisionHostDeny,
			Reason:   "target host is empty",
		}
	}

	taintAllowed := normalizeHostSet(p.TaintAllowedHosts)
	if tainted && !taintAllowed[h] {
		return EvaluationResult{
			Host:     h,
			Tainted:  tainted,
			Decision: DecisionTaintBlock,
			Reason:   fmt.Sprintf("tainted sandbox cannot disclose data to %s (not in taintAllowedHosts)", h),
		}
	}

	allowedReads := normalizeHostSet(p.AllowHosts)
	for inf := range normalizeHostSet(p.InferenceHosts) {
		allowedReads[inf] = true
	}
	if !allowedReads[h] {
		return EvaluationResult{
			Host:     h,
			Tainted:  tainted,
			Decision: DecisionHostDeny,
			Reason:   fmt.Sprintf("host %s is not in allowHosts or inferenceHosts", h),
		}
	}

	var matched []MatchedSecret
	for _, s := range p.Secrets {
		if normalizeHostSet(s.AllowedHosts)[h] {
			matched = append(matched, MatchedSecret{
				Header:      strings.TrimSpace(s.Header),
				Placeholder: strings.TrimSpace(s.Placeholder),
			})
		}
	}
	if len(matched) > 0 {
		return EvaluationResult{
			Host:           h,
			Tainted:        tainted,
			Decision:       DecisionPhantomInject,
			Reason:         fmt.Sprintf("host %s is allowlisted with %d phantom secret rule(s)", h, len(matched)),
			MatchedSecrets: matched,
		}
	}

	return EvaluationResult{
		Host:     h,
		Tainted:  tainted,
		Decision: DecisionAllow,
		Reason:   fmt.Sprintf("host %s is allowlisted", h),
	}
}

func normalizeHost(h string) string {
	trimmed := strings.TrimSpace(h)
	if hostPart, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = hostPart
	}
	return strings.Trim(strings.ToLower(trimmed), "[]")
}

func normalizeHostSet(hosts []string) map[string]bool {
	set := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if nh := normalizeHost(h); nh != "" {
			set[nh] = true
		}
	}
	return set
}
