package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogfPlainWhenDisabled(t *testing.T) {
	enabled = false
	var b bytes.Buffer
	Logf(&b, Find, "go", "got HTTP %d %s", 500, `{"status":500}`)
	if got, want := b.String(), "[FIND] [go] got HTTP 500 {\"status\":500}\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestColorizeStatusAndBody(t *testing.T) {
	enabled = true
	defer func() { enabled = false }()

	out := colorize(`HTTP 429 then returned 500, created (201) {"title":"x","status":401}`)
	for _, want := range []string{
		statusStyle(429) + "HTTP 429" + reset,
		"returned " + statusStyle(500) + "500" + reset,
		"(" + statusStyle(201) + "201" + reset + ")",
		"\x1b[36m\"title\"" + reset,
		"\x1b[32m\"x\"" + reset,
		"\x1b[33m401" + reset,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}
