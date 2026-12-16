package wrap_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aion-guard/internal/policy"
	"github.com/hi-donzy/aion-guard/internal/wrap"
)

func envToMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, item := range env {
		if k, v, ok := strings.Cut(item, "="); ok {
			out[k] = v
		}
	}
	return out
}

func TestBuildEnvValidation(t *testing.T) {
	invalidURLs := []string{
		"",
		"   ",
		"ftp://127.0.0.1:9443",
		"https://",
		"http://203.0.113.10:9443",
		"https://user:pass@203.0.113.10:9443",
		"http://user@127.0.0.1:9443",
	}
	for _, u := range invalidURLs {
		if _, _, _, err := wrap.BuildEnv(nil, wrap.Options{GateURL: u}); err == nil {
			t.Fatalf("expected GateURL %q to fail closed", u)
		}
	}

	validURLs := []string{
		"http://127.0.0.1:9443",
		"http://localhost:9443",
		"http://[::1]:9443",
		"https://203.0.113.10:9443",
	}
	for _, u := range validURLs {
		if _, _, _, err := wrap.BuildEnv(nil, wrap.Options{GateURL: u}); err != nil {
			t.Fatalf("expected GateURL %q to succeed, got %v", u, err)
		}
	}
}

func TestBuildEnvScrubbingAndPhantomInjection(t *testing.T) {
	baseEnv := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=sk-ant-real-secret",
		"openai_api_key=sk-openai-real-secret",
		"GITHUB_TOKEN=ghp_real_secret",
		"CUSTOM_API_KEY=real-custom-key",
		"DB_PASSWORD=real-db-pass",
		"NPM_TOKEN=real-npm-token",
		"APP_SECRET=real-app-secret",
		"BOLE_ADMIN_TOKEN=admin-secret-never-leak",
		"BOLE_TOKEN=host-bole-token",
		"KEEP_ME_API_KEY=should-stay",
	}

	pf := &policy.PolicyFile{
		Secrets: []policy.PolicySecretItem{
			{
				Header:       "x-api-key",
				Placeholder:  "PHANTOM_ANTHROPIC_POLICY",
				RealValue:    "${REAL_ANT_KEY}",
				AllowedHosts: []string{"api.anthropic.com"},
			},
			{
				Header:       "Authorization",
				Placeholder:  "Bearer PHANTOM_OPENAI_POLICY",
				RealValue:    "${REAL_OPENAI_KEY}",
				AllowedHosts: []string{"api.openai.com:443"},
			},
		},
	}

	env, stripped, injected, err := wrap.BuildEnv(baseEnv, wrap.Options{
		GateURL:      "https://203.0.113.20:9443/",
		Remote:       "https://203.0.113.20:8443",
		AgentToken:   "agent-tok-safe",
		Policy:       pf,
		KeepEnv:      []string{"KEEP_ME_API_KEY"},
		Placeholders: map[string]string{"DEEPSEEK_API_KEY": "PHANTOM_DS_OVERRIDE"},
	})
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}

	envMap := envToMap(env)
	if envMap["PATH"] != "/usr/bin" {
		t.Fatalf("expected PATH preserved, got %q", envMap["PATH"])
	}
	if envMap["KEEP_ME_API_KEY"] != "should-stay" {
		t.Fatalf("expected KeepEnv var preserved, got %q", envMap["KEEP_ME_API_KEY"])
	}
	for _, forbidden := range []string{"GITHUB_TOKEN", "CUSTOM_API_KEY", "DB_PASSWORD", "NPM_TOKEN", "APP_SECRET", "BOLE_ADMIN_TOKEN"} {
		if _, exists := envMap[forbidden]; exists {
			t.Fatalf("expected %s to be stripped", forbidden)
		}
	}

	// Verify injected values and zero real secret leakage.
	if envMap["HTTP_PROXY"] != "https://203.0.113.20:9443" || envMap["https_proxy"] != "https://203.0.113.20:9443" {
		t.Fatalf("unexpected proxy vars: %+v", injected)
	}
	if envMap["NO_PROXY"] != "127.0.0.1,localhost,::1" || envMap["no_proxy"] != "127.0.0.1,localhost,::1" {
		t.Fatalf("unexpected no_proxy vars: %+v", injected)
	}
	if envMap["BOLE_GATE"] != "https://203.0.113.20:9443" {
		t.Fatalf("unexpected BOLE_GATE: %q", envMap["BOLE_GATE"])
	}
	if envMap["ANTHROPIC_BASE_URL"] != "https://203.0.113.20:9443" || envMap["OPENAI_BASE_URL"] != "https://203.0.113.20:9443" || envMap["DEEPSEEK_BASE_URL"] != "https://203.0.113.20:9443" {
		t.Fatalf("unexpected base URLs: %+v", injected)
	}
	if envMap["ANTHROPIC_API_KEY"] != "PHANTOM_ANTHROPIC_POLICY" {
		t.Fatalf("expected policy placeholder for ANTHROPIC_API_KEY, got %q", envMap["ANTHROPIC_API_KEY"])
	}
	if envMap["OPENAI_API_KEY"] != "Bearer PHANTOM_OPENAI_POLICY" {
		t.Fatalf("expected policy placeholder for OPENAI_API_KEY, got %q", envMap["OPENAI_API_KEY"])
	}
	if envMap["DEEPSEEK_API_KEY"] != "PHANTOM_DS_OVERRIDE" {
		t.Fatalf("expected override placeholder for DEEPSEEK_API_KEY, got %q", envMap["DEEPSEEK_API_KEY"])
	}
	if envMap["BOLE_TOKEN"] != "agent-tok-safe" {
		t.Fatalf("expected BOLE_TOKEN=agent-tok-safe, got %q", envMap["BOLE_TOKEN"])
	}
	if envMap["BOLE_REMOTE"] != "https://203.0.113.20:8443" {
		t.Fatalf("expected BOLE_REMOTE set, got %q", envMap["BOLE_REMOTE"])
	}

	joined := strings.Join(env, "\n")
	for _, secret := range []string{"sk-ant-real-secret", "sk-openai-real-secret", "ghp_real_secret", "admin-secret-never-leak", "REAL_ANT_KEY"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("real secret %q leaked into wrapped env", secret)
		}
	}
	if len(stripped) < 7 {
		t.Fatalf("expected at least 7 stripped keys, got %v", stripped)
	}
}

func TestRunSubprocessExitCodeAndScrubbing(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}

	t.Setenv("ANTHROPIC_API_KEY", "real-host-key-must-be-scrubbed")
	t.Setenv("BOLE_ADMIN_TOKEN", "real-admin-token-must-be-scrubbed")

	var stdout, stderr bytes.Buffer
	code, err := wrap.Run(context.Background(), []string{
		shPath, "-c", `printf "%s|%s|%s" "$ANTHROPIC_API_KEY" "$BOLE_ADMIN_TOKEN" "$HTTP_PROXY"; exit 7`,
	}, wrap.Options{
		GateURL: "http://127.0.0.1:9443",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("wrap.Run: %v", err)
	}
	if code != 7 {
		t.Fatalf("expected exit code 7, got %d", code)
	}
	if got := stdout.String(); got != "PHANTOM_ANTHROPIC_KEY||http://127.0.0.1:9443" {
		t.Fatalf("unexpected child env output: %q", got)
	}

	// Empty command fails closed.
	if _, err := wrap.Run(context.Background(), nil, wrap.Options{GateURL: "http://127.0.0.1:9443"}); err == nil {
		t.Fatal("expected empty cmd to fail")
	}
	_ = filepath.Separator
	_ = os.DevNull
}
