// Package fetcher provides an HTTP client for pulling policy bundles from
// the AgentShield control plane.
package fetcher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/agentshield/agentshield/pkg/bundle"
)

const (
	defaultTimeout   = 30 * time.Second
	defaultUserAgent = "agentshield-sdk/1.0"
)

// Fetcher is an HTTP client that pulls bundles from a control plane endpoint.
type Fetcher struct {
	endpoint   string
	apiKey     string
	userAgent  string
	httpClient *http.Client
}

// Option configures a Fetcher.
type Option func(*Fetcher)

// WithAPIKey sets the API key used for Bearer authentication.
func WithAPIKey(key string) Option {
	return func(f *Fetcher) {
		f.apiKey = key
	}
}

// WithTimeout sets the HTTP client timeout. The default is 30 seconds.
func WithTimeout(d time.Duration) Option {
	return func(f *Fetcher) {
		f.httpClient.Timeout = d
	}
}

// WithHTTPClient replaces the default HTTP client entirely.
func WithHTTPClient(c *http.Client) Option {
	return func(f *Fetcher) {
		f.httpClient = c
	}
}

// WithUserAgent sets the User-Agent header sent with every request.
func WithUserAgent(ua string) Option {
	return func(f *Fetcher) {
		f.userAgent = ua
	}
}

// New creates a new Fetcher targeting the given control plane endpoint.
// The endpoint should be the base URL without a trailing slash
// (e.g. "https://api.agentshield.io").
func New(endpoint string, opts ...Option) *Fetcher {
	f := &Fetcher{
		endpoint:  strings.TrimRight(endpoint, "/"),
		userAgent: defaultUserAgent,
		httpClient: &http.Client{
			Timeout: defaultTimeout,
		},
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// Fetch downloads the latest bundle for the given tenant from the control plane.
// It issues a GET request to /v1/bundles/{tenantID}/latest and returns the
// parsed bundle.
func (f *Fetcher) Fetch(ctx context.Context, tenantID string) (*bundle.Bundle, error) {
	url := fmt.Sprintf("%s/v1/bundles/%s/latest", f.endpoint, tenantID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	f.setHeaders(req)

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, &Error{
			StatusCode: resp.StatusCode,
			Message:    string(body),
		}
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	b, err := bundle.LoadFromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("loading bundle: %w", err)
	}
	return b, nil
}

// FetchIfNewer downloads a new bundle only if the control plane has a version
// newer than currentVersion. It sends an If-None-Match header with the current
// version. If the server responds with 304 Not Modified, it returns
// (nil, false, nil). Otherwise it returns the new bundle and true.
func (f *Fetcher) FetchIfNewer(ctx context.Context, tenantID string, currentVersion int64) (*bundle.Bundle, bool, error) {
	url := fmt.Sprintf("%s/v1/bundles/%s/latest", f.endpoint, tenantID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, fmt.Errorf("creating request: %w", err)
	}
	f.setHeaders(req)
	req.Header.Set("If-None-Match", strconv.FormatInt(currentVersion, 10))

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, false, nil
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, false, &Error{
			StatusCode: resp.StatusCode,
			Message:    string(body),
		}
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("reading response body: %w", err)
	}

	b, err := bundle.LoadFromBytes(data)
	if err != nil {
		return nil, false, fmt.Errorf("loading bundle: %w", err)
	}
	return b, true, nil
}

// setHeaders applies common headers to an outgoing request.
func (f *Fetcher) setHeaders(req *http.Request) {
	if f.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+f.apiKey)
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "application/octet-stream")
}

// Error represents an HTTP error from the control plane.
type Error struct {
	StatusCode int
	Message    string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("control plane returned HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("control plane returned HTTP %d", e.StatusCode)
}
