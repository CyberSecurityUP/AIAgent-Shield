// Package tool provides tool call interception middleware for the AgentShield pipeline.
// These interceptors guard against common attack vectors when AI agents invoke
// external tools (HTTP APIs, shell commands, file I/O, databases).
package tool

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/agentshield/agentshield/pkg/decision"
	"github.com/agentshield/agentshield/pkg/intercept"
	"github.com/agentshield/agentshield/pkg/pipeline"
)

// defaultBlockedCIDRs are the private/reserved IP ranges that are always
// blocked to prevent SSRF attacks.
var defaultBlockedCIDRs = []string{
	"127.0.0.0/8",    // loopback
	"10.0.0.0/8",     // RFC 1918
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"169.254.0.0/16", // link-local
}

// SSRFInterceptor returns an interceptor that blocks HTTP tool calls targeting
// internal/private IP addresses or custom blocked hosts. It prevents Server-Side
// Request Forgery by refusing requests whose resolved host falls within private
// CIDR ranges or matches explicitly blocked hosts.
//
// blockedCIDRs adds extra CIDR ranges on top of the built-in private ranges.
// blockedHosts is a list of hostnames (without port) to block unconditionally.
func SSRFInterceptor(blockedCIDRs []string, blockedHosts []string) pipeline.Interceptor {
	// Pre-parse all CIDR networks at construction time.
	networks := make([]*net.IPNet, 0, len(defaultBlockedCIDRs)+len(blockedCIDRs))
	for _, cidr := range append(defaultBlockedCIDRs, blockedCIDRs...) {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		networks = append(networks, ipNet)
	}

	// Normalize blocked hosts to lowercase for case-insensitive matching.
	hostSet := make(map[string]struct{}, len(blockedHosts))
	for _, h := range blockedHosts {
		hostSet[strings.ToLower(h)] = struct{}{}
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			// Only act on HTTP tool calls.
			if ictx.Type != intercept.ToolCallHTTP {
				return next(ctx, ictx)
			}

			rawURL := ictx.Content.HTTPURL
			if rawURL == "" {
				return next(ctx, ictx)
			}

			parsed, err := url.Parse(rawURL)
			if err != nil {
				return decision.DenyResult("ssrf_invalid_url",
					fmt.Sprintf("invalid URL: %s", err.Error())), nil
			}

			hostname := parsed.Hostname()
			if hostname == "" {
				return decision.DenyResult("ssrf_missing_host", "URL has no host"), nil
			}

			// Check explicit host blocklist.
			if _, blocked := hostSet[strings.ToLower(hostname)]; blocked {
				return decision.DenyResult("ssrf_blocked_host",
					fmt.Sprintf("host %q is blocked", hostname)), nil
			}

			// Resolve the hostname to IP addresses and check each against blocked CIDRs.
			ips := resolveHost(hostname)
			for _, ip := range ips {
				for _, network := range networks {
					if network.Contains(ip) {
						return decision.DenyResult("ssrf_private_ip",
							fmt.Sprintf("URL resolves to private/blocked IP %s in %s", ip, network)), nil
					}
				}
			}

			return next(ctx, ictx)
		}
	}
}

// resolveHost resolves a hostname to a list of IPs. If the hostname is already
// an IP literal it is returned directly.
func resolveHost(hostname string) []net.IP {
	// Try parsing as an IP literal first.
	if ip := net.ParseIP(hostname); ip != nil {
		return []net.IP{ip}
	}
	// DNS lookup. On failure we return an empty slice; the request is not
	// blocked purely because DNS failed -- downstream may handle that.
	addrs, err := net.LookupHost(hostname)
	if err != nil {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// URLAllowlistInterceptor returns an interceptor that only allows HTTP tool
// calls whose target URL host matches one of the allowed domains. Subdomains
// are matched: if "example.com" is allowed, "api.example.com" is also allowed.
func URLAllowlistInterceptor(allowedDomains []string) pipeline.Interceptor {
	// Normalize to lowercase.
	normalized := make([]string, len(allowedDomains))
	for i, d := range allowedDomains {
		normalized[i] = strings.ToLower(d)
	}

	return func(next pipeline.Handler) pipeline.Handler {
		return func(ctx context.Context, ictx *intercept.Context) (*decision.Result, error) {
			if ictx.Type != intercept.ToolCallHTTP {
				return next(ctx, ictx)
			}

			rawURL := ictx.Content.HTTPURL
			if rawURL == "" {
				return decision.DenyResult("url_allowlist_empty", "no URL provided"), nil
			}

			parsed, err := url.Parse(rawURL)
			if err != nil {
				return decision.DenyResult("url_allowlist_invalid",
					fmt.Sprintf("invalid URL: %s", err.Error())), nil
			}

			hostname := strings.ToLower(parsed.Hostname())
			if hostname == "" {
				return decision.DenyResult("url_allowlist_no_host", "URL has no host"), nil
			}

			for _, allowed := range normalized {
				if hostname == allowed || strings.HasSuffix(hostname, "."+allowed) {
					return next(ctx, ictx)
				}
			}

			return decision.DenyResult("url_not_allowed",
				fmt.Sprintf("host %q is not in the URL allowlist", hostname)), nil
		}
	}
}
