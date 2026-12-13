package config

import (
	"path/filepath"
	"testing"
)

func TestExampleLoadsWithoutOptionalCredentials(t *testing.T) {
	// Expansion reads the entire file before YAML parsing. An inactive token
	// placeholder in a comment must not become a required environment value.
	for _, name := range []string{"FORTI_MCP_HTTP_TOKEN", "FMG_API_KEY", "FMG_RATING_API_KEY"} {
		t.Setenv(name, "")
	}
	for name, value := range map[string]string{
		"FMG_USERNAME": "example-manager", "FMG_PASSWORD": "fake$manager",
		"FAZ_USERNAME": "example-analyzer", "FAZ_PASSWORD": "fake$analyzer",
	} {
		t.Setenv(name, value)
	}

	cfg, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Profiles) != 2 || cfg.Profiles[0].Password != "fake$manager" {
		t.Fatal("example did not load both profiles and expand active credentials as expected")
	}
	if cfg.Server.HTTPBearerToken != "" || cfg.Server.HTTPTrustedProxy {
		t.Fatal("example unexpectedly enabled HTTP authentication or proxy trust")
	}
	if err := ValidateHTTPExposure("http", cfg.Server.ListenAddress, "", false); err != nil {
		t.Fatalf("local HTTP example: %v", err)
	}
}
