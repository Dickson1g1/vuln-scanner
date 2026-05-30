package config

import (
	"os"

	"github.com/BurntSushi/toml"
)

// Config holds all tunable settings for the scanner.
// Fields map directly to keys in .angela.toml or [tool.angela] in pyproject.toml.
type Config struct {
	// OSVEndpoint is the base URL for OSV.dev vulnerability queries.
	// Defaults to the public API — override for self-hosted instances.
	OSVEndpoint string `toml:"osv_endpoint"`

	// Rapid7APIKey is your Rapid7 InsightVM / Nexpose API token.
	// Set to "" to skip Rapid7 enrichment (OSV-only mode).
	// Get a free key at: https://www.rapid7.com/products/insightvm/
	Rapid7APIKey string `toml:"rapid7_api_key"`

	// NVDAPIKey speeds up NVD (National Vulnerability Database) requests.
	// Without a key requests are rate-limited to 5/30s; with one: 50/30s.
	// Free at: https://nvd.nist.gov/developers/request-an-api-key
	NVDAPIKey string `toml:"nvd_api_key"`

	// ConcurrentQueries is the maximum number of parallel CVE queries.
	// Higher = faster but may hit API rate limits.
	ConcurrentQueries int `toml:"concurrent_queries"`

	// CacheDir is where ETag cache files are stored.
	CacheDir string `toml:"cache_dir"`

	// IgnoreCVEs is a list of CVE IDs to suppress from the report.
	// Use for accepted-risk findings that are not actionable.
	IgnoreCVEs []string `toml:"ignore_cves"`

	// MinSeverity filters results — only show findings at or above this level.
	// Values: "LOW", "MEDIUM", "HIGH", "CRITICAL"
	MinSeverity string `toml:"min_severity"`

	// IncludePreRelease allows pre-release versions when suggesting updates.
	IncludePreRelease bool `toml:"include_pre_release"`
}

// defaults returns a Config with sensible out-of-the-box values.
// These are used when no config file is present or a field is omitted.
func defaults() Config {
	return Config{
		OSVEndpoint:       "https://api.osv.dev/v1",
		Rapid7APIKey:      "",
		NVDAPIKey:         "",
		ConcurrentQueries: 10,
		CacheDir:          ".vuln-cache",
		IgnoreCVEs:        []string{},
		MinSeverity:       "LOW",
		IncludePreRelease: false,
	}
}

// angelaTOML is the shape of .angela.toml — a flat config file.
type angelaTOML struct {
	Config `toml:",squash"` // squash embeds all Config fields at the top level
}

// pyprojectWrapper is the shape of pyproject.toml as far as we care.
// We only read [tool.angela] — all other sections are ignored.
type pyprojectWrapper struct {
	Tool struct {
		Angela Config `toml:"angela"`
	} `toml:"tool"`
}

// Load reads configuration from the first config file found in this order:
//  1. .angela.toml in the current directory
//  2. [tool.angela] section of pyproject.toml in the current directory
//  3. Built-in defaults (no file required)
//
// Missing fields in a found file fall back to defaults — partial configs work fine.
func Load() (*Config, error) {
	cfg := defaults()

	// Try .angela.toml first
	if data, err := os.ReadFile(".angela.toml"); err == nil {
		var a angelaTOML
		// Decode TOML — unknown keys are silently ignored
		if _, err := toml.Decode(string(data), &a); err != nil {
			return nil, fmt.Errorf("parsing .angela.toml: %w", err)
		}
		mergeConfig(&cfg, &a.Config)
		return &cfg, nil
	}

	// Fall back to pyproject.toml [tool.angela]
	if data, err := os.ReadFile("pyproject.toml"); err == nil {
		var p pyprojectWrapper
		if _, err := toml.Decode(string(data), &p); err == nil {
			mergeConfig(&cfg, &p.Tool.Angela)
		}
	}

	return &cfg, nil
}

// mergeConfig copies non-zero fields from src into dst.
// This lets a partial config file override only the fields it specifies
// without blowing away defaults for unspecified fields.
func mergeConfig(dst, src *Config) {
	if src.OSVEndpoint != ""      { dst.OSVEndpoint = src.OSVEndpoint }
	if src.Rapid7APIKey != ""     { dst.Rapid7APIKey = src.Rapid7APIKey }
	if src.NVDAPIKey != ""        { dst.NVDAPIKey = src.NVDAPIKey }
	if src.ConcurrentQueries > 0  { dst.ConcurrentQueries = src.ConcurrentQueries }
	if src.CacheDir != ""         { dst.CacheDir = src.CacheDir }
	if len(src.IgnoreCVEs) > 0    { dst.IgnoreCVEs = src.IgnoreCVEs }
	if src.MinSeverity != ""      { dst.MinSeverity = src.MinSeverity }
	if src.IncludePreRelease       { dst.IncludePreRelease = true }
}
