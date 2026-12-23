package policy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-guard/internal/policy"
)

func writePolicyTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadPolicyFileStrict(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "empty",
			content: "   \n",
			wantErr: "empty or null",
		},
		{
			name:    "null",
			content: "null",
			wantErr: "empty or null",
		},
		{
			name:    "unknown field",
			content: `{"allowHosts":["api.github.com"],"unknownField":true}`,
			wantErr: "unknown field",
		},
		{
			name:    "trailing json",
			content: `{"allowHosts":["api.github.com"]}{"extra":1}`,
			wantErr: "trailing JSON",
		},
		{
			name:    "malformed json",
			content: `{"allowHosts": [`,
			wantErr: "parse policy file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writePolicyTemp(t, tc.content)
			_, err := policy.LoadPolicyFile(path)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateSecretsAndEnvReferences(t *testing.T) {
	const sentinelSecret = "sk-real-super-secret-value-999"
	t.Setenv("AION_TEST_API_KEY", sentinelSecret)

	validPath := writePolicyTemp(t, `{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.openai.com"],
		"taintedPaths": [".env"],
		"taintAllowedHosts": ["api.openai.com"],
		"secrets": [
			{
				"header": "Authorization",
				"placeholder": "Bearer PHANTOM_OPENAI",
				"realValue": "Bearer ${AION_TEST_API_KEY}",
				"allowedHosts": ["api.openai.com"]
			},
			{
				"header": "X-Custom-Key",
				"placeholder": "PHANTOM_CUSTOM",
				"realValue": "env:AION_TEST_API_KEY",
				"allowedHosts": ["api.github.com"]
			}
		]
	}`)

	pf, err := policy.LoadPolicyFile(validPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile valid: %v", err)
	}
	if err := pf.Validate(true); err != nil {
		t.Fatalf("Validate(checkEnv=true) failed: %v", err)
	}

	// Unset env var fails when checkEnv=true, passes syntax check when checkEnv=false.
	unsetPF := policy.PolicyFile{
		AllowHosts: []string{"api.openai.com"},
		Secrets: []policy.PolicySecretItem{
			{
				Header:       "Authorization",
				Placeholder:  "PHANTOM",
				RealValue:    "${AION_UNSET_TEST_VAR}",
				AllowedHosts: []string{"api.openai.com"},
			},
		},
	}
	if err := unsetPF.Validate(false); err != nil {
		t.Fatalf("Validate(checkEnv=false) should allow unset env var, got %v", err)
	}
	if err := unsetPF.Validate(true); err == nil || !strings.Contains(err.Error(), "AION_UNSET_TEST_VAR") {
		t.Fatalf("expected unset env var error, got %v", err)
	}

	// Syntax errors in env references fail even when checkEnv=false.
	badRefs := []policy.PolicySecretItem{
		{Header: "Authorization", Placeholder: "P", RealValue: "", AllowedHosts: []string{"a.com"}},
		{Header: "Authorization", Placeholder: "P", RealValue: "env:", AllowedHosts: []string{"a.com"}},
		{Header: "Authorization", Placeholder: "P", RealValue: "${UNTERMINATED", AllowedHosts: []string{"a.com"}},
		{Header: "Authorization", Placeholder: "P", RealValue: "${}", AllowedHosts: []string{"a.com"}},
		{Header: "", Placeholder: "P", RealValue: "ok", AllowedHosts: []string{"a.com"}},
		{Header: "Authorization", Placeholder: "", RealValue: "ok", AllowedHosts: []string{"a.com"}},
		{Header: "Authorization", Placeholder: "P", RealValue: "ok", AllowedHosts: []string{"  "}},
	}
	for i, item := range badRefs {
		p := policy.PolicyFile{Secrets: []policy.PolicySecretItem{item}}
		if err := p.Validate(false); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}

func TestEvaluateSimulationAndSecretRedaction(t *testing.T) {
	const sentinelSecret = "sk-real-secret-must-never-leak"
	pf := policy.PolicyFile{
		AllowHosts:        []string{"api.github.com", "docs.example.com"},
		InferenceHosts:    []string{"api.openai.com"},
		TaintAllowedHosts: []string{"api.openai.com"},
		Secrets: []policy.PolicySecretItem{
			{
				Header:       "Authorization",
				Placeholder:  "Bearer PHANTOM_GH",
				RealValue:    sentinelSecret,
				AllowedHosts: []string{"api.github.com"},
			},
		},
	}

	// Allowlisted host with matching secret -> PHANTOM_INJECT without leaking RealValue.
	res := pf.Evaluate("API.GITHUB.COM", false)
	if res.Decision != policy.DecisionPhantomInject {
		t.Fatalf("expected PHANTOM_INJECT, got %s (%s)", res.Decision, res.Reason)
	}
	if len(res.MatchedSecrets) != 1 || res.MatchedSecrets[0].Header != "Authorization" || res.MatchedSecrets[0].Placeholder != "Bearer PHANTOM_GH" {
		t.Fatalf("unexpected matched secrets: %+v", res.MatchedSecrets)
	}
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), sentinelSecret) {
		t.Fatal("EvaluationResult leaked raw realValue in JSON")
	}

	// Allowlisted host without secret -> ALLOW.
	res = pf.Evaluate("docs.example.com", false)
	if res.Decision != policy.DecisionAllow {
		t.Fatalf("expected ALLOW, got %s", res.Decision)
	}

	// Non-allowlisted host -> HOST_DENY.
	res = pf.Evaluate("evil.example.com", false)
	if res.Decision != policy.DecisionHostDeny {
		t.Fatalf("expected HOST_DENY, got %s", res.Decision)
	}

	// Tainted sandbox to allowlisted host not in taintAllowedHosts -> TAINT_BLOCK.
	res = pf.Evaluate("api.github.com", true)
	if res.Decision != policy.DecisionTaintBlock {
		t.Fatalf("expected TAINT_BLOCK, got %s", res.Decision)
	}

	// Tainted sandbox to inferenceHost in taintAllowedHosts -> ALLOW.
	res = pf.Evaluate("api.openai.com", true)
	if res.Decision != policy.DecisionAllow {
		t.Fatalf("expected ALLOW for taint-allowed inference host, got %s", res.Decision)
	}

	// Host with explicit :port normalizes cleanly.
	res = pf.Evaluate("api.openai.com:443", true)
	if res.Decision != policy.DecisionAllow || res.Host != "api.openai.com" {
		t.Fatalf("expected ALLOW for api.openai.com:443, got %+v", res)
	}
	res = pf.Evaluate("api.github.com:443", false)
	if res.Decision != policy.DecisionPhantomInject || res.Host != "api.github.com" {
		t.Fatalf("expected PHANTOM_INJECT for api.github.com:443, got %+v", res)
	}
}

func TestConnectorValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "connectors.json")
	raw := `{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.anthropic.com"],
		"secrets": [],
		"connectors": {
			"git": {
				"allowed_remotes": ["github.com/org/repo"],
				"allowed_branches": ["main"],
				"token": "${TEST_GIT_CONN_TOKEN}",
				"author_name": "Agent",
				"author_email": "agent@example.com",
				"default_taint": 1
			},
			"ssh": {
				"identity_file": "env:TEST_SSH_KEY_PATH",
				"default_user": "deploy",
				"allowed_hosts": ["203.0.113.10"],
				"read_only_prefixes": ["git status"],
				"timeout_seconds": 30
			},
			"email": {
				"smtp_host": "smtp.example.com",
				"smtp_port": 587,
				"username": "bot@example.com",
				"password": "${TEST_SMTP_PASS}",
				"from": "bot@example.com",
				"use_tls": true,
				"allowed_recipients": ["team@example.com"]
			}
		}
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	pf, err := policy.LoadPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	if err := pf.Validate(false); err != nil {
		t.Fatalf("Validate(false): %v", err)
	}
	if got := strings.Join(pf.ConnectorNames(), ","); got != "git,ssh,email" {
		t.Fatalf("ConnectorNames() = %q, want git,ssh,email", got)
	}

	// checkEnv=true must fail when referenced connector env vars are missing.
	if err := pf.Validate(true); err == nil {
		t.Fatal("expected Validate(true) to fail when connector env vars are unset")
	}
	t.Setenv("TEST_GIT_CONN_TOKEN", "sentinel-git-token-never-print")
	t.Setenv("TEST_SSH_KEY_PATH", "/tmp/id_ed25519")
	t.Setenv("TEST_SMTP_PASS", "sentinel-smtp-pass-never-print")
	if err := pf.Validate(true); err != nil {
		t.Fatalf("Validate(true) with env set: %v", err)
	}

	// Invalid connector fields fail closed.
	invalidCases := []struct {
		name string
		mut  func(*policy.PolicyFile)
	}{
		{
			name: "git empty allowed_remotes",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Git.AllowedRemotes = nil },
		},
		{
			name: "git negative default_taint",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Git.DefaultTaint = -1 },
		},
		{
			name: "ssh empty allowed_hosts",
			mut:  func(p *policy.PolicyFile) { p.Connectors.SSH.AllowedHosts = []string{"  "} },
		},
		{
			name: "ssh negative timeout",
			mut:  func(p *policy.PolicyFile) { p.Connectors.SSH.TimeoutSeconds = -5 },
		},
		{
			name: "email empty smtp_host",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Email.SMTPHost = "" },
		},
		{
			name: "email invalid smtp_port 0",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Email.SMTPPort = 0 },
		},
		{
			name: "email invalid smtp_port 70000",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Email.SMTPPort = 70000 },
		},
		{
			name: "email empty from",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Email.From = " " },
		},
		{
			name: "email empty allowed_recipients",
			mut:  func(p *policy.PolicyFile) { p.Connectors.Email.AllowedRecipients = nil },
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			clone, err := policy.LoadPolicyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			tc.mut(&clone)
			if err := clone.Validate(false); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestValidateGitHubAndWebhookConnectors(t *testing.T) {
	const (
		ghToken     = "ghp_sentinel_github_token_never_echo"
		whSecret    = "whsec_sentinel_webhook_secret_never_echo"
		whAuthToken = "whauth_sentinel_webhook_auth_never_echo"
	)
	t.Setenv("GITHUB_TOKEN", ghToken)
	t.Setenv("WEBHOOK_SECRET", whSecret)
	t.Setenv("WEBHOOK_AUTH", whAuthToken)

	path := writePolicyTemp(t, `{
		"allowHosts": ["api.github.com"],
		"inferenceHosts": ["api.anthropic.com"],
		"secrets": [],
		"connectors": {
			"github": {
				"api_base_url": "https://api.github.com/",
				"allowed_repos": ["acme/widgets", "acme.tools/sub_repo-2"],
				"token": "${GITHUB_TOKEN}",
				"default_taint": 1,
				"timeout_seconds": 15
			},
			"webhook": {
				"allowed_url_prefixes": ["https://hooks.example.com/v1/", "https://events.example.org/ingest"],
				"allowed_methods": ["GET", "POST", "PUT", "PATCH"],
				"secret": "${WEBHOOK_SECRET}",
				"auth_header": "X-Webhook-Token",
				"auth_token": "env:WEBHOOK_AUTH",
				"default_taint": 2,
				"timeout_seconds": 10
			}
		}
	}`)
	pf, err := policy.LoadPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	if got := strings.Join(pf.ConnectorNames(), ","); got != "github,webhook" {
		t.Fatalf("ConnectorNames() = %q, want github,webhook", got)
	}
	if err := pf.Validate(false); err != nil {
		t.Fatalf("Validate(false): %v", err)
	}
	if err := pf.Validate(true); err != nil {
		t.Fatalf("Validate(true): %v", err)
	}

	// Deterministic full ordering preserves existing connector order and appends new ones.
	full := policy.PolicyFile{Connectors: &policy.PolicyConnectors{
		Git:     &policy.PolicyGitConnector{},
		SSH:     &policy.PolicySSHConnector{},
		Email:   &policy.PolicyEmailConnector{},
		GitHub:  &policy.PolicyGitHubConnector{},
		Webhook: &policy.PolicyWebhookConnector{},
	}}
	if got := strings.Join(full.ConnectorNames(), ","); got != "git,ssh,email,github,webhook" {
		t.Fatalf("ConnectorNames() full = %q, want git,ssh,email,github,webhook", got)
	}

	// Missing env references fail --check-env style validation (checkEnv=true)
	// and never echo raw secret values.
	for _, name := range []string{"GITHUB_TOKEN", "WEBHOOK_SECRET", "WEBHOOK_AUTH"} {
		t.Run("missing "+name, func(t *testing.T) {
			clone, err := policy.LoadPolicyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			err = clone.Validate(true)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("expected missing %s error, got %v", name, err)
			}
			for _, secret := range []string{ghToken, whSecret, whAuthToken} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("validation error leaked secret %q: %v", secret, err)
				}
			}
		})
	}

	invalidCases := []struct {
		name string
		mut  func(*policy.PolicyFile)
	}{
		{"github empty allowed_repos", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = nil }},
		{"github repo missing slash", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = []string{"owneronly"} }},
		{"github repo extra slash", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = []string{"a/b/c"} }},
		{"github repo dot owner", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = []string{"../repo"} }},
		{"github repo dot name", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = []string{"owner/.."} }},
		{"github repo whitespace", func(p *policy.PolicyFile) { p.Connectors.GitHub.AllowedRepos = []string{"owner/repo "} }},
		{"github api_base_url http", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "http://api.github.com" }},
		{"github api_base_url userinfo", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://user:pass@api.github.com" }},
		{"github api_base_url query", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/?x=1" }},
		{"github api_base_url fragment", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/#frag" }},
		{"github api_base_url dot segment", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/../v3" }},
		{"github api_base_url double slash", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com//v3" }},
		{"github api_base_url encoded dot", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/%2e%2e/v3" }},
		{"github api_base_url encoded slash", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/v3%2fadmin" }},
		{"github api_base_url encoded percent", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/%25" }},
		{"github api_base_url control char", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com/\x00" }},
		{"github api_base_url backslash", func(p *policy.PolicyFile) { p.Connectors.GitHub.APIBaseURL = "https://api.github.com\\v3" }},
		{"github negative default_taint", func(p *policy.PolicyFile) { p.Connectors.GitHub.DefaultTaint = -1 }},
		{"github negative timeout", func(p *policy.PolicyFile) { p.Connectors.GitHub.TimeoutSeconds = -1 }},
		{"github invalid token ref", func(p *policy.PolicyFile) { p.Connectors.GitHub.Token = "${UNTERMINATED" }},
		{"webhook empty allowed_url_prefixes", func(p *policy.PolicyFile) { p.Connectors.Webhook.AllowedURLPrefixes = nil }},
		{"webhook prefix http", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"http://hooks.example.com"}
		}},
		{"webhook prefix userinfo", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"https://user:pass@hooks.example.com"}
		}},
		{"webhook prefix query", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"https://hooks.example.com?token=1"}
		}},
		{"webhook prefix dot segment", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"https://hooks.example.com/../x"}
		}},
		{"webhook prefix double slash", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"https://hooks.example.com//x"}
		}},
		{"webhook prefix encoded slash", func(p *policy.PolicyFile) {
			p.Connectors.Webhook.AllowedURLPrefixes = []string{"https://hooks.example.com/%2f"}
		}},
		{"webhook invalid method DELETE", func(p *policy.PolicyFile) { p.Connectors.Webhook.AllowedMethods = []string{"DELETE"} }},
		{"webhook invalid method lowercase", func(p *policy.PolicyFile) { p.Connectors.Webhook.AllowedMethods = []string{"post"} }},
		{"webhook duplicate method", func(p *policy.PolicyFile) { p.Connectors.Webhook.AllowedMethods = []string{"POST", "POST"} }},
		{"webhook auth_header without token", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthToken = "" }},
		{"webhook auth_token without header", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "" }},
		{"webhook invalid auth_header space", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "Bad Header" }},
		{"webhook invalid auth_header newline", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "X-Bad\nHeader" }},
		{"webhook forbidden header Host", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "Host" }},
		{"webhook forbidden header Content-Length", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "content-length" }},
		{"webhook forbidden header Transfer-Encoding", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "Transfer-Encoding" }},
		{"webhook forbidden header Connection", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "Connection" }},
		{"webhook forbidden header X-AionOS", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthHeader = "x-aionos-internal" }},
		{"webhook negative default_taint", func(p *policy.PolicyFile) { p.Connectors.Webhook.DefaultTaint = -1 }},
		{"webhook negative timeout", func(p *policy.PolicyFile) { p.Connectors.Webhook.TimeoutSeconds = -1 }},
		{"webhook invalid secret ref", func(p *policy.PolicyFile) { p.Connectors.Webhook.Secret = "${UNTERMINATED" }},
		{"webhook invalid auth_token ref", func(p *policy.PolicyFile) { p.Connectors.Webhook.AuthToken = "env:" }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			clone, err := policy.LoadPolicyFile(path)
			if err != nil {
				t.Fatal(err)
			}
			tc.mut(&clone)
			err = clone.Validate(false)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			for _, secret := range []string{ghToken, whSecret, whAuthToken} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("validation error leaked secret %q: %v", secret, err)
				}
			}
		})
	}
}

func TestValidateEnvVarNameAndField(t *testing.T) {
	validNames := []string{"GEMINI_API_KEY", "_PRIVATE", "a1", "OPENROUTER_API_KEY"}
	for _, name := range validNames {
		if !policy.ValidEnvVarName(name) {
			t.Fatalf("expected %q to be a valid envVar name", name)
		}
	}
	invalidNames := []string{"", " ", "1BAD", "BAD-NAME", "BAD NAME", "BAD=NAME", "BAD.NAME", "BAD\nNAME"}
	for _, name := range invalidNames {
		if policy.ValidEnvVarName(name) {
			t.Fatalf("expected %q to be rejected as envVar name", name)
		}
	}

	path := writePolicyTemp(t, `{
		"allowHosts": ["generativelanguage.googleapis.com"],
		"inferenceHosts": ["generativelanguage.googleapis.com"],
		"secrets": [{
			"header": "x-goog-api-key",
			"placeholder": "PHANTOM_GEMINI",
			"realValue": "${AION_TEST_API_KEY}",
			"allowedHosts": ["generativelanguage.googleapis.com"],
			"envVar": "GEMINI_API_KEY"
		}]
	}`)
	pf, err := policy.LoadPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFile with envVar: %v", err)
	}
	if len(pf.Secrets) != 1 || pf.Secrets[0].EnvVar != "GEMINI_API_KEY" {
		t.Fatalf("unexpected decoded envVar: %+v", pf.Secrets)
	}
	if err := pf.Validate(false); err != nil {
		t.Fatalf("Validate(false) with valid envVar: %v", err)
	}

	for _, bad := range []string{"1BAD", "BAD NAME", "BAD=NAME", "BAD-NAME"} {
		badPF := policy.PolicyFile{
			AllowHosts: []string{"example.com"},
			Secrets: []policy.PolicySecretItem{
				{
					Header:       "X-Key",
					Placeholder:  "PHANTOM",
					RealValue:    "value",
					AllowedHosts: []string{"example.com"},
					EnvVar:       bad,
				},
			},
		}
		if err := badPF.Validate(false); err == nil || !strings.Contains(err.Error(), "envVar") {
			t.Fatalf("expected invalid envVar %q error, got %v", bad, err)
		}
	}
}

func TestValidateRejectsReservedEnvVar(t *testing.T) {
	for _, reserved := range []string{
		"HTTPS_PROXY",
		"https_proxy",
		"NO_PROXY",
		"BOLE_GATE",
		"BOLE_TOKEN",
		"OPENAI_BASE_URL",
		"openai_base_url",
	} {
		pf := policy.PolicyFile{
			AllowHosts: []string{"example.com"},
			Secrets: []policy.PolicySecretItem{
				{
					Header:       "X-Key",
					Placeholder:  "PHANTOM",
					RealValue:    "value",
					AllowedHosts: []string{"example.com"},
					EnvVar:       reserved,
				},
			},
		}
		if err := pf.Validate(false); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("expected reserved envVar %q to be rejected, got %v", reserved, err)
		}
	}
}
