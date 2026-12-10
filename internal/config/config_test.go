package config

import (
	"path/filepath"
	"testing"
)

func TestConfigLoadSaveAndResolution(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load missing file should succeed: %v", err)
	}

	if err := cfg.SetKey("api-key", "secret-1234567890"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetKey("data-file", "/shared/hibp-data.json"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetKey("exclude-spam", "true"); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.APIKey != "secret-1234567890" || reloaded.DataFile != "/shared/hibp-data.json" || !reloaded.ExcludeSpam {
		t.Fatalf("unexpected reloaded config: %+v", reloaded)
	}

	// Precedence: flag > env > config
	t.Setenv(EnvAPIKey, "env-key")
	if k, src := reloaded.ResolveAPIKey(""); k != "env-key" || src == "config" {
		t.Fatalf("expected env key, got %q (%s)", k, src)
	}
	if k, src := reloaded.ResolveAPIKey("flag-key"); k != "flag-key" || src != "flag" {
		t.Fatalf("expected flag key, got %q (%s)", k, src)
	}

	if masked := MaskSecret("1234567890abcdef"); masked != "1234...cdef" {
		t.Fatalf("unexpected masked secret: %q", masked)
	}
}
