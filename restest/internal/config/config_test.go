package config

import "testing"

func TestValidateTarget_LoopbackAllowed(t *testing.T) {
	cases := []string{
		"http://localhost:8080",
		"http://127.0.0.1:8881",
		"http://[::1]:8080",
		"http://foo.localhost:9090",
		"http://10.0.0.5:8080",  // RFC1918 private
		"http://192.168.1.5:80", // RFC1918 private
		"http://172.16.0.1:80",  // RFC1918 private
	}
	for _, u := range cases {
		if err := ValidateTarget(u, false); err != nil {
			t.Errorf("ValidateTarget(%q, false) = %v, want nil", u, err)
		}
	}
}

func TestValidateTarget_RemoteRejectedByDefault(t *testing.T) {
	cases := []string{
		"http://example.com",
		"http://8.8.8.8",
		"https://api.production-service.com:443",
	}
	for _, u := range cases {
		if err := ValidateTarget(u, false); err == nil {
			t.Errorf("ValidateTarget(%q, false) = nil, want error", u)
		}
	}
}

func TestValidateTarget_AllowRemoteOverrides(t *testing.T) {
	if err := ValidateTarget("http://example.com", true); err != nil {
		t.Errorf("ValidateTarget with allowRemote=true should not error, got %v", err)
	}
}

func TestValidateTarget_InvalidURL(t *testing.T) {
	if err := ValidateTarget("://not a url", false); err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestConfig_Validate_Defaults(t *testing.T) {
	c := &Config{
		Targets:     []Target{{Name: "java", BaseURL: DefaultJavaURL}, {Name: "go", BaseURL: DefaultGoURL}},
		Scenario:    "login-flood",
		RPS:         10,
		Concurrency: 4,
		Duration:    1,
		Timeout:     1,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
}

func TestConfig_Validate_RejectsRemoteTarget(t *testing.T) {
	c := &Config{
		Targets:     []Target{{Name: "evil", BaseURL: "http://example.com"}},
		Scenario:    "login-flood",
		RPS:         10,
		Concurrency: 4,
		Duration:    1,
		Timeout:     1,
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for remote target without --allow-remote")
	}
}

func TestConfig_Validate_RejectsEmptyTargets(t *testing.T) {
	c := &Config{Scenario: "login-flood", RPS: 10, Concurrency: 4, Duration: 1, Timeout: 1}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for no targets")
	}
}

func TestConfig_Validate_RejectsDuplicateNames(t *testing.T) {
	c := &Config{
		Targets:     []Target{{Name: "java", BaseURL: DefaultJavaURL}, {Name: "java", BaseURL: DefaultGoURL}},
		Scenario:    "login-flood",
		RPS:         10,
		Concurrency: 4,
		Duration:    1,
		Timeout:     1,
	}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for duplicate target names")
	}
}

func TestConfig_Validate_RejectsBadNumericFields(t *testing.T) {
	base := func() Config {
		return Config{
			Targets:     []Target{{Name: "java", BaseURL: DefaultJavaURL}},
			Scenario:    "login-flood",
			RPS:         10,
			Concurrency: 4,
			Duration:    1,
			Timeout:     1,
		}
	}

	t.Run("rps", func(t *testing.T) {
		c := base()
		c.RPS = 0
		if err := c.Validate(); err == nil {
			t.Fatal("expected error for rps=0")
		}
	})
	t.Run("concurrency", func(t *testing.T) {
		c := base()
		c.Concurrency = 0
		if err := c.Validate(); err == nil {
			t.Fatal("expected error for concurrency=0")
		}
	})
	t.Run("duration", func(t *testing.T) {
		c := base()
		c.Duration = 0
		if err := c.Validate(); err == nil {
			t.Fatal("expected error for duration=0")
		}
	})
	t.Run("scenario", func(t *testing.T) {
		c := base()
		c.Scenario = ""
		if err := c.Validate(); err == nil {
			t.Fatal("expected error for empty scenario")
		}
	})
}
