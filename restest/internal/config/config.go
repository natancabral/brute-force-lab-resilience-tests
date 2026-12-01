// Package config holds CLI configuration parsing and validation for restest,
// including the loopback-only guardrail that keeps this tool scoped to the
// user's own local services.
package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Target is a named base URL this tool will run scenarios against
// (e.g. "java" -> http://localhost:8080).
type Target struct {
	Name    string
	BaseURL string
}

// Config is the fully parsed and validated CLI configuration.
type Config struct {
	Targets     []Target
	Scenario    string
	RPS         float64
	Concurrency int
	Duration    time.Duration
	ReportPath  string
	Timeout     time.Duration
	AllowRemote bool
}

// Defaults mirror docs-and-reports/CONTRACT.md's port table: java-api 8881, golang-api
// 8882, csharp-api 8883, python-api 8884, rust-api 8885.
const (
	DefaultJavaURL   = "http://localhost:8881"
	DefaultGoURL     = "http://localhost:8882"
	DefaultCsharpURL = "http://localhost:8883"
	DefaultPythonURL = "http://localhost:8884"
	DefaultRustURL   = "http://localhost:8885"

	DefaultRPS         = 30.0
	DefaultConcurrency = 8
	DefaultDuration    = 20 * time.Second
	DefaultTimeout     = 5 * time.Second
	DefaultReportPath  = "report.json"
)

// ValidateTarget enforces the loopback/private-use guardrail: unless
// allowRemote is set, the target host must resolve (lexically, without a DNS
// lookup) to loopback, a well-known localhost-ish name, or an RFC1918/ULA
// private-use address. This keeps restest scoped to the user's own local
// services and refuses to be pointed at third-party or production hosts by
// accident.
func ValidateTarget(rawURL string, allowRemote bool) error {
	if allowRemote {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid target URL %q: %w", rawURL, err)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("target URL %q has no host", rawURL)
	}
	if isLoopbackOrPrivateHost(host) {
		return nil
	}
	return fmt.Errorf(
		"target host %q in %q is not loopback/localhost/private-use; "+
			"restest only tests your own local services by default. "+
			"Pass --allow-remote to override",
		host, rawURL,
	)
}

func isLoopbackOrPrivateHost(host string) bool {
	h := strings.ToLower(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "0.0.0.0" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return false
}

// Validate checks the full config for consistency and applies the loopback
// guardrail to every target.
func (c *Config) Validate() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("no targets configured")
	}
	seen := map[string]bool{}
	for _, t := range c.Targets {
		if t.Name == "" {
			return fmt.Errorf("target has empty name")
		}
		if seen[t.Name] {
			return fmt.Errorf("duplicate target name %q", t.Name)
		}
		seen[t.Name] = true
		if t.BaseURL == "" {
			return fmt.Errorf("target %q has empty URL", t.Name)
		}
		if _, err := url.Parse(t.BaseURL); err != nil {
			return fmt.Errorf("target %q has invalid URL %q: %w", t.Name, t.BaseURL, err)
		}
		if err := ValidateTarget(t.BaseURL, c.AllowRemote); err != nil {
			return err
		}
	}
	if c.Scenario == "" {
		return fmt.Errorf("no scenario configured")
	}
	if c.RPS <= 0 {
		return fmt.Errorf("rps must be > 0, got %v", c.RPS)
	}
	if c.Concurrency <= 0 {
		return fmt.Errorf("concurrency must be > 0, got %v", c.Concurrency)
	}
	if c.Duration <= 0 {
		return fmt.Errorf("duration must be > 0, got %v", c.Duration)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be > 0, got %v", c.Timeout)
	}
	return nil
}
