package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	EnvAPIKey     = "HIBP_API_KEY"
	EnvDataFile   = "HIBP_DATA_FILE"
	EnvConfigFile = "HIBP_CONFIG_FILE"
	EnvBaseURL    = "HIBP_API_BASE_URL"

	DefaultDataFileName = "hibp-data.json"
	DefaultAPIBaseURL   = "https://haveibeenpwned.com/api/v3"
)

type Config struct {
	APIKey             string `json:"api_key,omitempty"`
	DataFile           string `json:"data_file,omitempty"`
	APIBaseURL         string `json:"api_base_url,omitempty"`
	ExcludeUnverified  bool   `json:"exclude_unverified,omitempty"`
	ExcludeSpam        bool   `json:"exclude_spam,omitempty"`
	ExcludeRetired     bool   `json:"exclude_retired,omitempty"`
	ExcludePastes      bool   `json:"exclude_pastes,omitempty"`
	ExcludeStealerLogs bool   `json:"exclude_stealer_logs,omitempty"`
}

func DefaultConfigPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvConfigFile)); env != "" {
		return ExpandPath(env), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(dir, "hibp", "config.json"), nil
}

func ExpandPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return filepath.Clean(p)
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return &Config{}, nil
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) Save(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	encoded, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(dir, ".hibp-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func (c *Config) ResolveAPIKey(flagVal string) (key string, source string) {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v, "flag"
	}
	if v := strings.TrimSpace(os.Getenv(EnvAPIKey)); v != "" {
		return v, "env (" + EnvAPIKey + ")"
	}
	if v := strings.TrimSpace(c.APIKey); v != "" {
		return v, "config"
	}
	return "", "unset"
}

func (c *Config) ResolveDataFile(flagVal string) (path string, source string) {
	if v := strings.TrimSpace(flagVal); v != "" {
		return ExpandPath(v), "flag"
	}
	if v := strings.TrimSpace(os.Getenv(EnvDataFile)); v != "" {
		return ExpandPath(v), "env (" + EnvDataFile + ")"
	}
	if v := strings.TrimSpace(c.DataFile); v != "" {
		return ExpandPath(v), "config"
	}
	return DefaultDataFileName, "default (current directory)"
}

func (c *Config) ResolveAPIBaseURL() string {
	if v := strings.TrimSpace(os.Getenv(EnvBaseURL)); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(c.APIBaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return DefaultAPIBaseURL
}

func (c *Config) SetKey(key, value string) error {
	norm := strings.ToLower(strings.TrimSpace(key))
	switch norm {
	case "api-key", "api_key":
		c.APIKey = strings.TrimSpace(value)
	case "data-file", "data_file":
		c.DataFile = strings.TrimSpace(value)
	case "api-base-url", "api_base_url":
		c.APIBaseURL = strings.TrimSpace(value)
	case "exclude-unverified", "exclude_unverified":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q (use true or false)", key, value)
		}
		c.ExcludeUnverified = b
	case "exclude-spam", "exclude_spam":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q (use true or false)", key, value)
		}
		c.ExcludeSpam = b
	case "exclude-retired", "exclude_retired":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q (use true or false)", key, value)
		}
		c.ExcludeRetired = b
	case "exclude-pastes", "exclude_pastes":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q (use true or false)", key, value)
		}
		c.ExcludePastes = b
	case "exclude-stealer-logs", "exclude_stealer_logs":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q (use true or false)", key, value)
		}
		c.ExcludeStealerLogs = b
	default:
		return fmt.Errorf("unknown config key %q (valid keys: api-key, data-file, api-base-url, exclude-unverified, exclude-spam, exclude-retired, exclude-pastes, exclude-stealer-logs)", key)
	}
	return nil
}

func (c *Config) UnsetKey(key string) error {
	norm := strings.ToLower(strings.TrimSpace(key))
	switch norm {
	case "api-key", "api_key":
		c.APIKey = ""
	case "data-file", "data_file":
		c.DataFile = ""
	case "api-base-url", "api_base_url":
		c.APIBaseURL = ""
	case "exclude-unverified", "exclude_unverified":
		c.ExcludeUnverified = false
	case "exclude-spam", "exclude_spam":
		c.ExcludeSpam = false
	case "exclude-retired", "exclude_retired":
		c.ExcludeRetired = false
	case "exclude-pastes", "exclude_pastes":
		c.ExcludePastes = false
	case "exclude-stealer-logs", "exclude_stealer_logs":
		c.ExcludeStealerLogs = false
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}

func MaskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(not set)"
	}
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + "..." + s[len(s)-4:]
}
