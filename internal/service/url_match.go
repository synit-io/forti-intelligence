package service

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// webTarget is the normalized form of the URL under evaluation: lower-case
// host without port, the request path, and host+path for pattern matching.
type webTarget struct {
	Host string
	Path string
	Full string
}

// maxWebTargetLength bounds the URL under evaluation. FortiOS itself accepts
// no longer URLs, and an unbounded value would be matched against every entry
// of every web filter profile.
const maxWebTargetLength = 4096

// maxURLFilterPatternLength bounds the pattern this evaluator compiles. A very
// long pattern costs time in every lookup and is not a configuration the
// FortiGate accepts either.
const maxURLFilterPatternLength = 1024

func parseWebTarget(raw string) (webTarget, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return webTarget{}, fmt.Errorf("url is required")
	}
	if len(value) > maxWebTargetLength {
		return webTarget{}, fmt.Errorf("url is longer than %d bytes; pass one URL or hostname", maxWebTargetLength)
	}
	if !strings.Contains(value, "://") {
		if hasSchemePrefix(value) {
			// "https:/example.com" would otherwise be read as host "https".
			return webTarget{}, fmt.Errorf("invalid url; write the address in full, for example https://www.example.com/path")
		}
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return webTarget{}, fmt.Errorf("invalid url; use a hostname or a full address such as https://www.example.com/path")
	}
	// A trailing dot is the same DNS name; match it like the pattern side,
	// which drops it in splitURLPattern.
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if net.ParseIP(host) == nil {
		if err := validateDestinationHostname(host); err != nil {
			return webTarget{}, fmt.Errorf("invalid url: use a valid hostname or IP address")
		}
	}
	path := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}
	if path == "/" {
		path = ""
	}
	return webTarget{Host: host, Path: path, Full: host + path}, nil
}

// hasSchemePrefix reports a scheme-like prefix that is not followed by "//",
// such as https:/example.com. Without this check the value is taken for a host
// name and the URL is evaluated against the wrong host.
func hasSchemePrefix(value string) bool {
	prefix, rest, found := strings.Cut(value, ":")
	if !found || prefix == "" || !strings.HasPrefix(rest, "/") {
		return false
	}
	for _, character := range prefix {
		switch {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9', character == '+', character == '-', character == '.':
		default:
			return false
		}
	}
	return true
}

// splitURLPattern removes a scheme and separates host and path parts of a
// FortiOS URL pattern. Patterns are matched case-insensitively.
func splitURLPattern(pattern string) (host, path string) {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if index := strings.Index(pattern, "://"); index >= 0 {
		pattern = pattern[index+3:]
	}
	host, path, _ = strings.Cut(pattern, "/")
	if path != "" {
		path = "/" + path
	}
	return strings.TrimSuffix(host, "."), path
}

// matchSimpleURL follows the FortiOS "simple" semantics: the host matches
// exactly or as a subdomain, and a pattern path must appear in the request
// path. A pattern without a path matches every path on that host.
func matchSimpleURL(pattern string, target webTarget) bool {
	host, path := splitURLPattern(pattern)
	if host == "" {
		return false
	}
	host = strings.TrimPrefix(host, "*.")
	if target.Host != host && !strings.HasSuffix(target.Host, "."+host) {
		return false
	}
	if path == "" {
		return true
	}
	return strings.Contains(strings.ToLower(target.Path), strings.TrimSuffix(path, "/"))
}

func wildcardToRegexp(pattern string) (*regexp.Regexp, error) {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if index := strings.Index(pattern, "://"); index >= 0 {
		pattern = pattern[index+3:]
	}
	var builder strings.Builder
	builder.WriteString("(?i)")
	if strings.HasPrefix(pattern, "*.") {
		// FortiOS 6.0.5+: "*.example.com" also matches "example.com".
		builder.WriteString("^(.*\\.)?")
		pattern = strings.TrimPrefix(pattern, "*.")
	}
	if !strings.HasPrefix(builder.String(), "(?i)^") {
		builder.WriteString("^")
	}
	for _, character := range pattern {
		switch character {
		case '*':
			builder.WriteString(".*")
		case '?':
			builder.WriteString(".")
		default:
			builder.WriteString(regexp.QuoteMeta(string(character)))
		}
	}
	switch {
	case strings.HasSuffix(pattern, "*"):
		builder.WriteString("$")
	case strings.Contains(pattern, "/"):
		builder.WriteString("$")
	default:
		// A host-only pattern applies to every path on that host.
		builder.WriteString("(/.*)?$")
	}
	return regexp.Compile(builder.String())
}

type urlFilterMatch struct {
	Matched    bool
	Unresolved bool
	Note       string
}

// matchURLFilterEntry reports whether one static URL filter entry applies to
// the target. Unsupported expressions and referrer conditions are reported as
// unresolved instead of being silently ignored.
func matchURLFilterEntry(entry fortinet.URLFilterEntry, target webTarget) urlFilterMatch {
	if entry.Status == "disable" {
		return urlFilterMatch{}
	}
	if strings.TrimSpace(entry.URL) == "" {
		return urlFilterMatch{}
	}
	if len(entry.URL) > maxURLFilterPatternLength {
		return urlFilterMatch{Unresolved: true, Note: fmt.Sprintf("entry %d has a %d-byte pattern, longer than the %d bytes this evaluator compiles; verify it on the FortiGate", entry.ID, len(entry.URL), maxURLFilterPatternLength)}
	}
	var matched bool
	switch entry.Type {
	case "", "simple":
		matched = matchSimpleURL(entry.URL, target)
	case "wildcard":
		expression, err := wildcardToRegexp(entry.URL)
		if err != nil {
			return urlFilterMatch{Unresolved: true, Note: fmt.Sprintf("wildcard entry %d %q could not be evaluated: %v", entry.ID, entry.URL, err)}
		}
		matched = expression.MatchString(target.Full)
	case "regex":
		expression, err := regexp.Compile("(?i)" + entry.URL)
		if err != nil {
			return urlFilterMatch{Unresolved: true, Note: fmt.Sprintf("regex entry %d %q uses syntax this evaluator cannot compile (%v); verify on the FortiGate", entry.ID, entry.URL, err)}
		}
		matched = expression.MatchString(target.Full)
	default:
		return urlFilterMatch{Unresolved: true, Note: fmt.Sprintf("entry %d has unsupported type %q", entry.ID, entry.Type)}
	}
	if !matched {
		return urlFilterMatch{}
	}
	if strings.TrimSpace(entry.ReferrerHost) != "" {
		return urlFilterMatch{Unresolved: true, Note: fmt.Sprintf("entry %d %q matches the URL but only applies when the HTTP referrer host is %q; the referrer is unknown here", entry.ID, entry.URL, entry.ReferrerHost)}
	}
	return urlFilterMatch{Matched: true}
}
