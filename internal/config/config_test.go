package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const analyzerYAML = "\nprofiles: [{name: faz, product: fortianalyzer, url: 'https://faz.invalid', api_key: test}]\n"

func TestDefaultRefreshIntervalIsHourly(t *testing.T) {
	cfg := Default()
	if cfg.Server.RefreshInterval != "1h" || cfg.RefreshIntervalDuration() != time.Hour {
		t.Fatalf("refresh interval = %q (%v), want 1h", cfg.Server.RefreshInterval, cfg.RefreshIntervalDuration())
	}
}

func TestAuditSyslogConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.yaml")
	for _, tc := range []struct {
		target, caFile string
		valid          bool
	}{
		{"tcp://logs.example.net:514", "", true},
		{"tls://[::1]:6514", "", true},
		{"logs.example.net:6514", "", false},
		{"udp://logs.example.net:514", "", false},
		{"tls://:6514", "", false},
		{"tls://logs.example.net", "", false},
		{"tls://logs.example.net:65536", "", false},
		{"tls://user:secret@logs.example.net:6514", "", false},
		{"tls://logs.example.net:6514/path", "", false},
		{"tls://logs.example.net:6514?x=1", "", false},
		{"tcp://logs.example.net:514", "private.pem", false},
		{"", "private.pem", false},
	} {
		t.Run(tc.target+" "+tc.caFile, func(t *testing.T) {
			contents := "server:\n  audit:\n    syslog:\n      target: \"" + tc.target + "\"\n      ca_file: \"" + tc.caFile + "\"\n"
			if err := os.WriteFile(path, []byte(contents+analyzerYAML), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, Load error=%v", tc.valid, err)
			}
			if tc.valid && cfg.Server.Audit.Syslog.Target != tc.target {
				t.Fatalf("target = %q, want %q", cfg.Server.Audit.Syslog.Target, tc.target)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Fatalf("configuration error exposed a credential: %v", err)
			}
		})
	}
	for _, tc := range []struct{ settings, want string }{
		{"      targte: tls://logs.example.net:6514", "targte"},
		{"      target: tls://logs.example.net:6514\n      ca_file: " + path + ".missing", "server.audit.syslog.ca_file:"},
		{"      target: tls://logs.example.net:6514\n      ca_file: " + path, "server.audit.syslog.ca_file has no readable PEM certificates"},
	} {
		if err := os.WriteFile(path, []byte("server:\n  audit:\n    syslog:\n"+tc.settings+analyzerYAML), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Load() error = %v, want %q", err, tc.want)
		}
	}
}

func TestAuditSyslogSuppressHTTPStdout(t *testing.T) {
	for _, tc := range []struct {
		name, settings, wantError string
		wantSuppression           bool
	}{
		{name: "omitted", settings: `target: tcp://logs.example.net:514`},
		{name: "false without a target", settings: `suppress_http_stdout: false`},
		{name: "true with a target", settings: `target: tls://logs.example.net:6514, suppress_http_stdout: true`, wantSuppression: true},
		{name: "true without a target", settings: `suppress_http_stdout: true`, wantError: "suppress_http_stdout requires server.audit.syslog.target"},
		{name: "true with a blank target", settings: `target: "  ", suppress_http_stdout: true`, wantError: "suppress_http_stdout requires server.audit.syslog.target"},
		{name: "true with an invalid target", settings: `target: udp://logs.example.net:514, suppress_http_stdout: true`, wantError: "server.audit.syslog.target must be"},
		{name: "wrong type", settings: `suppress_http_stdout: never`, wantError: "server.audit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.yaml")
			contents := "server:\n  audit:\n    syslog: {" + tc.settings + "}\n"
			if err := os.WriteFile(path, []byte(contents+analyzerYAML), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("Load() error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Server.Audit.Syslog.SuppressHTTPStdout; got != tc.wantSuppression {
				t.Fatalf("suppress_http_stdout = %v, want %v", got, tc.wantSuppression)
			}
		})
	}
}

func TestAuditSyslogIdentityConfiguration(t *testing.T) {
	const target = "tcp://logs.example.net:514"
	for _, tc := range []struct {
		name, target, userHeader, systemID, wantError string
		trustedProxy                                  bool
	}{
		{name: "both omitted"},
		{name: "both configured", target: target, userHeader: "x-Audit-User_1", systemID: strings.Repeat("é", 64), trustedProxy: true},
		{name: "user header without trusted proxy", target: target, userHeader: "X-Audit-User", wantError: "user_header requires server.http_trusted_proxy"},
		{name: "user header needs a target", userHeader: "X-Audit-User", wantError: "user_header requires server.audit.syslog.target"},
		{name: "system ID needs a target", target: " ", systemID: "mcp-1", wantError: "system_id requires server.audit.syslog.target"},
		{name: "header with spaces", target: target, userHeader: "X Audit User", wantError: "valid HTTP header field name"},
		{name: "header with colon", target: target, userHeader: "X-Audit-User:", wantError: "valid HTTP header field name"},
		{name: "header with non-ASCII letter", target: target, userHeader: "X-Üser", wantError: "valid HTTP header field name"},
		{name: "blank system ID", target: target, systemID: " ", wantError: "system_id must be printable UTF-8"},
		{name: "system ID too long", target: target, systemID: strings.Repeat("é", 65), wantError: "system_id must be printable UTF-8"},
		{name: "system ID with control character", target: target, systemID: "mcp-1\n", wantError: "system_id must be printable UTF-8"},
		{name: "system ID with invisible format character", target: target, systemID: "mcp-1\u200b", wantError: "system_id must be printable UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.yaml")
			trustedProxy := ""
			if tc.trustedProxy {
				trustedProxy = "  http_trusted_proxy: true\n"
			}
			contents := fmt.Sprintf("server:\n%s  audit:\n    syslog:\n      target: %q\n      user_header: %q\n      system_id: %q\n",
				trustedProxy, tc.target, tc.userHeader, tc.systemID)
			if err := os.WriteFile(path, []byte(contents+analyzerYAML), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("Load() error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			syslog := cfg.Server.Audit.Syslog
			if syslog.UserHeader != tc.userHeader || syslog.SystemID != tc.systemID {
				t.Fatalf("unexpected syslog identity settings: %#v", syslog)
			}
		})
	}

	for _, header := range []string{"AUTHORIZATION", "proxy-authorization", "cooKIE", "Set-Cookie", "X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token", "X-Amz-Security-Token"} {
		_, _, err := (AuditSyslogConfig{Target: target, UserHeader: header}).Endpoint()
		if err == nil || !strings.Contains(err.Error(), "must not name a credential header") {
			t.Errorf("Endpoint() accepted credential header %q: %v", header, err)
		}
	}
}

func TestLoadSelectsIndependentNamedProfiles(t *testing.T) {
	t.Setenv("FMG_USER", "fmg-reader")
	t.Setenv("FMG_PASS", "fmg-secret")
	t.Setenv("FAZ_USER", "faz-reader")
	t.Setenv("FAZ_PASS", "faz-secret")

	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(`
server:
  refresh_interval: 1m
profiles:
  - name: fmg-secondary
    product: fortimanager
    url: https://fmg-secondary.example.invalid
    username: backup
    password: backup-secret
  - name: fmg-primary
    product: fortimanager
    url: https://fmg.example.invalid
    username: ${FMG_USER}
    password: ${FMG_PASS}
    default: true
  - name: faz-primary
    product: fortianalyzer
    url: https://faz.example.invalid
    username: ${FAZ_USER}
    password: ${FAZ_PASS}
    default: true
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	fmg, err := cfg.Profile("", ProductFortiManager)
	if err != nil || fmg.Name != "fmg-primary" || fmg.Username != "fmg-reader" || fmg.Password != "fmg-secret" {
		t.Fatalf("default FMG profile = %q, error = %v", fmg.Name, err)
	}
	faz, err := cfg.Profile("", ProductFortiAnalyzer)
	if err != nil || faz.Name != "faz-primary" || faz.Username != "faz-reader" || faz.Password != "faz-secret" {
		t.Fatalf("default FAZ profile = %q, error = %v", faz.Name, err)
	}
	secondary, err := cfg.Profile("fmg-secondary", ProductFortiManager)
	if err != nil || secondary.Name != "fmg-secondary" || secondary.Username != "backup" {
		t.Fatalf("named secondary profile = %q, error = %v", secondary.Name, err)
	}
}

func TestServerDurationValidationOrder(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{{Name: "faz", Product: ProductFortiAnalyzer, URL: "https://faz.invalid", APIKey: "test"}}
	cfg.Server.RefreshInterval, cfg.Server.RequestTimeout, cfg.Server.RefreshTimeout = "0", "bad", "-1s"
	for _, tc := range []struct {
		setting *string
		want    string
	}{
		{&cfg.Server.RefreshInterval, "refresh_interval: must be greater than zero"},
		{&cfg.Server.RequestTimeout, "request_timeout: time: invalid duration"},
		{&cfg.Server.RefreshTimeout, "refresh_timeout: must be greater than zero"},
	} {
		if err := cfg.Validate(); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Fatalf("Validate() error = %v, want %q", err, tc.want)
		}
		*tc.setting = "1m"
	}
}

func TestLoadNormalizesProfileADOMAllowlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	contents := []byte(`
profiles:
  - name: fmg
    product: fortimanager
    url: https://fmg.example.invalid
    api_key: api-key
    adoms: [" test-adom-primary ", test-adom-primary, test-adom-customer-a]
`)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got, want := cfg.Profiles[0].ADOMs, []string{"test-adom-primary", "test-adom-customer-a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("profile ADOMs = %#v, want %#v", got, want)
	}
}

func TestValidateLeavesProfilesUnchanged(t *testing.T) {
	for _, invalid := range []bool{true, false} {
		profile := ProfileConfig{
			Name: " fmg ", Product: "FortiManager", URL: "https://fmg.example.invalid/",
			ADOMs: []string{" test-adom-primary ", "test-adom-primary"}, APIKey: "test",
		}
		if invalid {
			profile.URL = ""
		}
		cfg := Default()
		cfg.Profiles = []ProfileConfig{profile}
		err := cfg.Validate()
		if invalid && (err == nil || !strings.Contains(err.Error(), ".url is required")) || !invalid && err != nil {
			t.Fatalf("invalid=%v: Validate() error = %v", invalid, err)
		}
		if !reflect.DeepEqual(cfg.Profiles[0], profile) {
			t.Errorf("invalid=%v: Validate() changed the caller's profile, name is now %q", invalid, cfg.Profiles[0].Name)
		}
	}
}

func TestValidateRejectsInsecureProfileURLUnlessExplicitlyAllowed(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{{
		Name: "fmg", Product: ProductFortiManager, URL: "http://fmg.example.invalid", Username: "u", Password: "p",
	}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allow_insecure_http") {
		t.Fatalf("Validate() error = %v, want explicit insecure HTTP error", err)
	}
	cfg.Profiles[0].AllowInsecureHTTP = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with lab override error = %v", err)
	}
}

func TestValidateAcceptsAPIKeyWithoutUsername(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{{
		Name: "fmg", Product: ProductFortiManager, URL: "https://fmg.example.invalid", APIKey: "api-key",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want API-key-only profile to be valid", err)
	}
}

func TestValidateRejectsMultipleDefaultsPerProduct(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{
		{Name: "fmg-a", Product: ProductFortiManager, URL: "https://a.example.invalid", Username: "u", Password: "p", Default: true},
		{Name: "fmg-b", Product: ProductFortiManager, URL: "https://b.example.invalid", Username: "u", Password: "p", Default: true},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "both default") {
		t.Fatalf("Validate() error = %v, want duplicate default error", err)
	}
}

func TestValidateHTTPExposure(t *testing.T) {
	tests := []struct {
		name    string
		address string
		token   string
		proxy   bool
		wantErr bool
	}{
		{name: "loopback without token", address: "127.0.0.1:8080"},
		{name: "remote with token", address: "0.0.0.0:8080", token: "secret"},
		{name: "remote trusted proxy", address: "0.0.0.0:8080", proxy: true},
		{name: "remote unauthenticated", address: "0.0.0.0:8080", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateHTTPExposure("http", test.address, test.token, test.proxy)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateHTTPExposure() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestToolConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, yaml  string
		rateEnabled bool
		wantError   bool
	}{
		{"default", "server: {}", true, false},
		{"disabled", "server:\n  tools:\n    rate_url: false\n    inventory_status: true", false, false},
		{"legacy YAML", "defaults: &defaults {rate_url: off, inventory_status: on}\nserver:\n  tools:\n    <<: *defaults", false, false},
		{"duplicate", "server:\n  tools:\n    rate_url: false\n    rate_url: true", false, true},
		{"unknown", "server:\n  tools:\n    rate_urll: false", false, true},
		{"wrong type", "server:\n  tools:\n    rate_url: disabled", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml+analyzerYAML), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if (err != nil) != tc.wantError {
				t.Fatalf("Load() error = %v", err)
			}
			if err != nil {
				return
			}
			if cfg.Server.ToolEnabled("rate_url") != tc.rateEnabled {
				t.Fatal("wrong rate_url availability")
			}
			if !cfg.Server.ToolEnabled("inventory_status") {
				t.Fatal("inventory_status must stay enabled")
			}
		})
	}
}

// B4: only ${NAME} is a reference. A bare "$" in a password survives, and an
// unset or empty variable fails the load instead of blanking a credential.
func TestExpandConfigEnvReferences(t *testing.T) {
	t.Setenv("FORTI_TEST_VALUE", "resolved")
	t.Setenv("FORTI_TEST_EMPTY", "")
	expanded, err := expandConfigEnv([]byte("a: ${FORTI_TEST_VALUE}\nb: pa$$word\nc: $HOME\nd: 100$\n"))
	if err != nil {
		t.Fatalf("expandConfigEnv() error = %v", err)
	}
	if want := "a: resolved\nb: pa$$word\nc: $HOME\nd: 100$\n"; string(expanded) != want {
		t.Fatalf("expandConfigEnv() = %q, want %q", expanded, want)
	}
	for _, name := range []string{"FORTI_TEST_UNSET", "FORTI_TEST_EMPTY"} {
		if _, err := expandConfigEnv([]byte("token: ${" + name + "}")); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("expandConfigEnv(unset %s) error = %v, want a missing-variable error", name, err)
		}
	}
	os.Unsetenv("FORTI_TEST_VALUE")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  http_bearer_token: \"${FORTI_TEST_VALUE}\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "FORTI_TEST_VALUE") {
		t.Fatalf("Load() with an unset reference error = %v, want it to name the variable", err)
	}
}

// B3: a path that shadows a built-in endpoint would make one of the two
// handlers unreachable, so the configuration is rejected.
func TestLoadRejectsReservedMCPPath(t *testing.T) {
	for _, path := range []string{"/healthz", "/ready/", "/metrics"} {
		file := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(file, []byte("server:\n  mcp_path: "+path+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(file); err == nil || !strings.Contains(err.Error(), "conflicts") {
			t.Fatalf("Load(mcp_path %s) error = %v, want a conflict error", path, err)
		}
	}
}

func TestRequireApplianceProfile(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != ErrNoProfiles {
		t.Fatalf("empty profiles: %v", err)
	}
	cfg.Profiles = []ProfileConfig{{Name: "faz", Product: ProductFortiAnalyzer, URL: "https://faz.invalid", APIKey: "test"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("analyzer alone: %v", err)
	}
}

func TestLiteralMCPPath(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{{Name: "faz", Product: ProductFortiAnalyzer, URL: "https://faz.invalid", APIKey: "test"}}
	for _, path := range []string{"/", "/mcp/", "/mcp/{name}", "/bad{", "/mcp?x", "/a#x", "/a//b", "/a/../b", "/./mcp", "/x%2Fy", "/a b", "/x\\y", "/x\ny"} {
		cfg.Server.MCPPath = path
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "mcp_path") {
			t.Errorf("path %q: %v", path, err)
		}
	}
	for _, path := range []string{"mcp", "/team-a/mcp.v2"} {
		cfg.Server.MCPPath = path
		if err := cfg.Validate(); err != nil {
			t.Errorf("path %q: %v", path, err)
		}
	}
}

func TestConfigSourcePrecedence(t *testing.T) {
	dir := t.TempDir()
	env, flag := filepath.Join(dir, "env.yaml"), filepath.Join(dir, "flag.yaml")
	for _, path := range []string{env, flag} {
		if err := os.WriteFile(path, []byte(analyzerYAML), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FORTI_INTELLIGENCE_CONFIG", env)
	for input, want := range map[string]string{"": env, flag: flag} {
		cfg, err := Load(input)
		if err != nil || cfg.SourcePath != want {
			t.Errorf("Load(%q) source=%q error=%v", input, cfg.SourcePath, err)
		}
	}
}

func TestProfileAuthorizationIsReserved(t *testing.T) {
	cfg := Default()
	cfg.Profiles = []ProfileConfig{{Name: "manager", Product: ProductFortiManager, URL: "https://manager.invalid", APIKey: "synthetic", Headers: map[string]string{"aUtHoRiZaTiOn": "test-marker"}}}
	cfg.Rating = RatingConfig{FortiManagerProfile: "manager", Device: "test-device", ADOM: "test-adom-one", APIKey: "rating-test"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "Authorization") || strings.Contains(err.Error(), "test-marker") {
		t.Fatalf("validation: %v", err)
	}
	cfg.Profiles[0].Headers = map[string]string{"X-Site": "lab"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rating, err := cfg.RatingProfile()
	if err != nil || rating.APIKey != "rating-test" || rating.Headers["X-Site"] != "lab" {
		t.Fatal("dedicated profile lost its account or routing header")
	}
}
