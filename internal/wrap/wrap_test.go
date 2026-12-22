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

func TestBuildEnvGeminiOpenRouterDefaults(t *testing.T) {
	baseEnv := []string{
		"PATH=/usr/bin",
		"GEMINI_API_KEY=real-gemini-secret",
		"GOOGLE_API_KEY=real-google-secret",
		"OPENROUTER_API_KEY=real-openrouter-secret",
	}
	env, _, injected, err := wrap.BuildEnv(baseEnv, wrap.Options{
		GateURL: "http://127.0.0.1:9443",
	})
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	envMap := envToMap(env)
	if envMap["GEMINI_API_KEY"] != "PHANTOM_GEMINI_KEY" {
		t.Fatalf("GEMINI_API_KEY = %q", envMap["GEMINI_API_KEY"])
	}
	if envMap["GOOGLE_API_KEY"] != "PHANTOM_GEMINI_KEY" {
		t.Fatalf("GOOGLE_API_KEY = %q", envMap["GOOGLE_API_KEY"])
	}
	if envMap["OPENROUTER_API_KEY"] != "PHANTOM_OPENROUTER_KEY" {
		t.Fatalf("OPENROUTER_API_KEY = %q", envMap["OPENROUTER_API_KEY"])
	}
	for _, key := range []string{"GEMINI_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "OPENROUTER_BASE_URL"} {
		if envMap[key] != "http://127.0.0.1:9443" {
			t.Fatalf("%s = %q, want gate URL", key, envMap[key])
		}
	}
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"real-gemini-secret", "real-google-secret", "real-openrouter-secret"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("real secret %q leaked into wrapped env", secret)
		}
	}
	if injected["GEMINI_API_KEY"] != "PHANTOM_GEMINI_KEY" {
		t.Fatalf("unexpected injected map: %+v", injected)
	}
}

func TestBuildEnvPolicyHostMappingAndCustomEnvVar(t *testing.T) {
	pf := &policy.PolicyFile{
		Secrets: []policy.PolicySecretItem{
			{
				Header:       "x-goog-api-key",
				Placeholder:  "PHANTOM_GEMINI_POLICY",
				RealValue:    "${REAL_GEMINI}",
				AllowedHosts: []string{"generativelanguage.googleapis.com"},
			},
			{
				Header:       "Authorization",
				Placeholder:  "Bearer PHANTOM_OR_POLICY",
				RealValue:    "${REAL_OPENROUTER}",
				AllowedHosts: []string{"openrouter.ai:443"},
			},
			{
				Header:       "X-Custom-Key",
				Placeholder:  "PHANTOM_CUSTOM_LLM",
				RealValue:    "${REAL_CUSTOM}",
				AllowedHosts: []string{"custom.example.com"},
				EnvVar:       "CUSTOM_LLM_KEY",
			},
			{
				Header:       "X-Invalid-Key",
				Placeholder:  "PHANTOM_BAD_ENV",
				RealValue:    "${REAL_BAD}",
				AllowedHosts: []string{"bad.example.com"},
				EnvVar:       "1BAD",
			},
		},
	}

	env, _, _, err := wrap.BuildEnv(nil, wrap.Options{
		GateURL:      "https://203.0.113.20:9443",
		Policy:       pf,
		Placeholders: map[string]string{"GEMINI_API_KEY": "PHANTOM_GEMINI_OVERRIDE"},
	})
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	envMap := envToMap(env)
	if envMap["GEMINI_API_KEY"] != "PHANTOM_GEMINI_OVERRIDE" {
		t.Fatalf("explicit placeholder should win for GEMINI_API_KEY, got %q", envMap["GEMINI_API_KEY"])
	}
	if envMap["GOOGLE_API_KEY"] != "PHANTOM_GEMINI_POLICY" {
		t.Fatalf("GOOGLE_API_KEY = %q, want PHANTOM_GEMINI_POLICY", envMap["GOOGLE_API_KEY"])
	}
	if envMap["OPENROUTER_API_KEY"] != "Bearer PHANTOM_OR_POLICY" {
		t.Fatalf("OPENROUTER_API_KEY = %q", envMap["OPENROUTER_API_KEY"])
	}
	if envMap["CUSTOM_LLM_KEY"] != "PHANTOM_CUSTOM_LLM" {
		t.Fatalf("CUSTOM_LLM_KEY = %q", envMap["CUSTOM_LLM_KEY"])
	}
	if _, exists := envMap["1BAD"]; exists {
		t.Fatal("invalid envVar name must not be injected")
	}
	if strings.Contains(strings.Join(env, "\n"), "PHANTOM_BAD_ENV") {
		t.Fatal("placeholder from invalid envVar rule leaked into env")
	}

	// x-goog-api-key header fallback applies when no host matched and envVar is empty.
	fallback := &policy.PolicyFile{
		Secrets: []policy.PolicySecretItem{
			{
				Header:       "x-goog-api-key",
				Placeholder:  "PHANTOM_GOOG_HEADER",
				RealValue:    "${REAL_GOOG}",
				AllowedHosts: []string{"proxy.internal.example"},
			},
		},
	}
	env, _, _, err = wrap.BuildEnv(nil, wrap.Options{
		GateURL: "https://203.0.113.20:9443",
		Policy:  fallback,
	})
	if err != nil {
		t.Fatalf("BuildEnv fallback: %v", err)
	}
	envMap = envToMap(env)
	if envMap["GEMINI_API_KEY"] != "PHANTOM_GOOG_HEADER" {
		t.Fatalf("expected x-goog-api-key fallback to GEMINI_API_KEY, got %q", envMap["GEMINI_API_KEY"])
	}
}

func TestBuildEnvRejectsReservedPolicyEnvVar(t *testing.T) {
	for _, reserved := range []string{
		"HTTPS_PROXY",
		"NO_PROXY",
		"BOLE_GATE",
		"BOLE_TOKEN",
		"OPENAI_BASE_URL",
	} {
		pf := &policy.PolicyFile{
			Secrets: []policy.PolicySecretItem{
				{
					Header:       "X-Key",
					Placeholder:  "PHANTOM_RESERVED",
					RealValue:    "${REAL_KEY}",
					AllowedHosts: []string{"api.openai.com"},
					EnvVar:       reserved,
				},
			},
		}
		_, _, _, err := wrap.BuildEnv(nil, wrap.Options{
			GateURL: "http://127.0.0.1:9443",
			Policy:  pf,
		})
		if err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("expected reserved envVar %q to fail closed, got %v", reserved, err)
		}
	}
}
