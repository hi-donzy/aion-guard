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
}

// PolicySecretItem defines one phantom placeholder -> real secret mapping scoped to specific hosts.
type PolicySecretItem struct {
	Header       string   `json:"header"`
	Placeholder  string   `json:"placeholder"`
	RealValue    string   `json:"realValue"`
	AllowedHosts []string `json:"allowedHosts"`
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
		if err := validateSecretValue(s.RealValue, checkEnv); err != nil {
			return fmt.Errorf("policy secret[%d] (%s): %w", i, header, err)
		}
	}
	return nil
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
