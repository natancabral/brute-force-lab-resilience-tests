// Package ui formats restest's console output: every line starts with a
// level badge drawn on a colored background (INFO, LOAD, OK, WARN, ERROR,
// FIND, CRIT), followed by the target name in its own color.
//
// Color is off by default so tests and redirected output stay plain text;
// main calls Init to turn it on when stdout is a terminal. NO_COLOR (any
// value) forces it off and FORCE_COLOR forces it on.
package ui

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Level is the severity of a log line. Each level has its own badge.
type Level int

const (
	Info  Level = iota // neutral progress information
	Load               // waiting / work in progress
	OK                 // a defense held, a check passed
	Warn               // unexpected but not a security problem
	Error              // the tool itself failed (setup, network, ...)
	Find               // possible security finding
	Crit               // confirmed security finding (bypass, data leak)
)

const reset = "\x1b[0m"

type badge struct {
	label string
	style string // SGR: background + foreground (+ bold)
}

// Labels are padded to the same width so messages line up.
var badges = map[Level]badge{
	Info:  {" INFO  ", "\x1b[44;97m"},    // blue
	Load:  {" LOAD  ", "\x1b[46;30m"},    // cyan
	OK:    {" OK    ", "\x1b[42;30m"},    // green
	Warn:  {" WARN  ", "\x1b[43;30m"},    // yellow
	Error: {" ERROR ", "\x1b[41;97m"},    // red
	Find:  {" FIND  ", "\x1b[45;97m"},    // magenta
	Crit:  {" CRIT  ", "\x1b[1;101;97m"}, // bold on bright red
}

// Foreground colors per API so interleaved output is easy to tell apart.
var targetColors = map[string]string{
	"java":   "\x1b[33m", // yellow
	"go":     "\x1b[36m", // cyan
	"csharp": "\x1b[35m", // magenta
	"python": "\x1b[34m", // blue
	"rust":   "\x1b[31m", // red
}

var enabled bool

// Init enables color when w is a terminal, honoring NO_COLOR / FORCE_COLOR.
func Init(w *os.File) {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		enabled = false
		return
	}
	if v := os.Getenv("FORCE_COLOR"); v != "" && v != "0" {
		enabled = true
		return
	}
	fi, err := w.Stat()
	enabled = err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// Enabled reports whether color output is on.
func Enabled() bool { return enabled }

// Badge returns the level label, colored when enabled.
func Badge(l Level) string {
	b := badges[l]
	if !enabled {
		return "[" + strings.TrimSpace(b.label) + "]"
	}
	return b.style + b.label + reset
}

// Target returns the target name in brackets, in its color when enabled.
func Target(name string) string {
	c, ok := targetColors[name]
	if !enabled || !ok {
		return "[" + name + "]"
	}
	return "\x1b[1m" + c + "[" + name + "]" + reset
}

// Bold wraps s in bold when enabled.
func Bold(s string) string {
	if !enabled {
		return s
	}
	return "\x1b[1m" + s + reset
}

// Paint applies the badge colors of level l to s (used for table cells).
func Paint(l Level, s string) string {
	if !enabled {
		return s
	}
	return badges[l].style + s + reset
}

// statusStyle picks the background for an HTTP status by class. 429 gets
// its own color because it is the rate limiter answering, which is what
// most scenarios are looking for.
func statusStyle(code int) string {
	switch {
	case code == 429:
		return "\x1b[48;5;208;30m" // orange
	case code >= 500:
		return "\x1b[41;97m" // red
	case code >= 400:
		return "\x1b[43;30m" // yellow
	case code >= 300:
		return "\x1b[46;30m" // cyan
	case code >= 200:
		return "\x1b[42;30m" // green
	default:
		return "\x1b[100;97m" // gray (0 = no response)
	}
}

// Status returns s (text containing the code) painted with the color of
// HTTP status code.
func Status(code int, s string) string {
	if !enabled {
		return s
	}
	return statusStyle(code) + s + reset
}

var (
	// "HTTP 429", "returned 500", "got 401", "(201)".
	statusRe = regexp.MustCompile(`\b(HTTP|returned|got) (\d{3})\b|\((\d{3})\)`)

	jsonKeyRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"(\s*:)`)
	jsonStrRe = regexp.MustCompile(`(:\s*)"((?:[^"\\]|\\.)*)"`)
	jsonNumRe = regexp.MustCompile(`(:\s*)(-?\d+(?:\.\d+)?|true|false|null)\b`)
)

// ColorStatuses paints every HTTP status code found in msg.
func ColorStatuses(msg string) string {
	if !enabled {
		return msg
	}
	return statusRe.ReplaceAllStringFunc(msg, func(m string) string {
		sm := statusRe.FindStringSubmatch(m)
		if sm[3] != "" { // "(201)": paint just the digits
			code, _ := strconv.Atoi(sm[3])
			return "(" + Status(code, sm[3]) + ")"
		}
		code, _ := strconv.Atoi(sm[2])
		if sm[1] == "HTTP" {
			return Status(code, "HTTP "+sm[2])
		}
		return sm[1] + " " + Status(code, sm[2])
	})
}

// colorJSON highlights a response body snippet: keys cyan, strings green,
// numbers/literals yellow. It is regex based, which is fine for the short,
// possibly truncated bodies restest prints.
func colorJSON(s string) string {
	s = jsonKeyRe.ReplaceAllString(s, "\x1b[36m\"$1\""+reset+"$2")
	s = jsonStrRe.ReplaceAllString(s, "$1\x1b[32m\"$2\""+reset)
	s = jsonNumRe.ReplaceAllString(s, "$1\x1b[33m$2"+reset)
	return s
}

// colorize applies status and response-body colors to a log message.
func colorize(msg string) string {
	if !enabled {
		return msg
	}
	// Bodies are printed last in a line, so everything from the first JSON
	// object onward is treated as a response body.
	if i := strings.Index(msg, `{"`); i >= 0 {
		return ColorStatuses(msg[:i]) + colorJSON(msg[i:])
	}
	return ColorStatuses(msg)
}

// Logf writes one line: badge, target and the formatted message. target may
// be empty for lines that are not about a specific API.
func Logf(w io.Writer, l Level, target, format string, args ...any) {
	prefix := Badge(l) + " "
	if target != "" {
		prefix += Target(target) + " "
	}
	fmt.Fprint(w, prefix+colorize(fmt.Sprintf(format, args...))+"\n")
}
