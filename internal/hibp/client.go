package hibp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseURL   = "https://haveibeenpwned.com/api/v3"
	DefaultUserAgent = "hibp-cli/1.0"
	defaultRPM       = 10
	maxRetries429    = 5
	maxRetries5xx    = 3
)

var ErrStealerLogsUnavailable = errors.New("stealer logs unavailable for this email or subscription")

type APIError struct {
	StatusCode int
	Endpoint   string
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HIBP API error (HTTP %d on %s): %s", e.StatusCode, e.Endpoint, e.Message)
	}
	return fmt.Sprintf("HIBP API error (HTTP %d on %s)", e.StatusCode, e.Endpoint)
}

type Client struct {
	baseURL    string
	apiKey     string
	userAgent  string
	httpClient *http.Client

	mu          sync.Mutex
	minInterval time.Duration
	lastReqTime time.Time

	onRateWait func(wait time.Duration, attempt int)
	sleepFn    func(ctx context.Context, d time.Duration) error
}

type Option func(*Client)

func WithBaseURL(u string) Option {
	return func(c *Client) {
		if strings.TrimSpace(u) != "" {
			c.baseURL = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
}

func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if strings.TrimSpace(ua) != "" {
			c.userAgent = ua
		}
	}
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

func WithMinInterval(d time.Duration) Option {
	return func(c *Client) {
		c.minInterval = d
	}
}

func WithRateWaitCallback(fn func(wait time.Duration, attempt int)) Option {
	return func(c *Client) {
		c.onRateWait = fn
	}
}

func WithSleepFunc(fn func(ctx context.Context, d time.Duration) error) Option {
	return func(c *Client) {
		if fn != nil {
			c.sleepFn = fn
		}
	}
}

func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL:     DefaultBaseURL,
		apiKey:      strings.TrimSpace(apiKey),
		userAgent:   DefaultUserAgent,
		httpClient:  &http.Client{Timeout: 30 * time.Second},
		minInterval: intervalForRPM(defaultRPM),
		sleepFn:     sleepWithContext,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func intervalForRPM(rpm int) time.Duration {
	if rpm <= 0 {
		rpm = defaultRPM
	}
	// Space requests evenly across the minute with a small safety cushion.
	base := time.Minute / time.Duration(rpm)
	cushion := 200 * time.Millisecond
	if base < 300*time.Millisecond {
		cushion = 50 * time.Millisecond
	}
	return base + cushion
}

func (c *Client) SetRPM(rpm int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.minInterval = intervalForRPM(rpm)
}

func (c *Client) SubscriptionStatus(ctx context.Context) (*SubscriptionStatus, error) {
	body, status, err := c.doGet(ctx, "/subscription/status", false)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &APIError{StatusCode: status, Endpoint: "/subscription/status", Message: extractErrorMessage(body)}
	}
	var out SubscriptionStatus
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode subscription status: %w", err)
	}
	return &out, nil
}

func (c *Client) BreachesForAccount(ctx context.Context, email string) ([]Breach, error) {
	endpoint := "/breachedaccount/" + url.PathEscape(email) + "?truncateResponse=false&includeUnverified=true"
	body, status, err := c.doGet(ctx, endpoint, true)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, &APIError{StatusCode: status, Endpoint: "/breachedaccount", Message: extractErrorMessage(body)}
	}
	var out []Breach
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode breaches for %s: %w", email, err)
	}
	return out, nil
}

func (c *Client) PastesForAccount(ctx context.Context, email string) ([]Paste, error) {
	endpoint := "/pasteaccount/" + url.PathEscape(email)
	body, status, err := c.doGet(ctx, endpoint, true)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, &APIError{StatusCode: status, Endpoint: "/pasteaccount", Message: extractErrorMessage(body)}
	}
	var out []Paste
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode pastes for %s: %w", email, err)
	}
	return out, nil
}

func (c *Client) StealerLogsForEmail(ctx context.Context, email string) ([]string, error) {
	endpoint := "/stealerlogsbyemail/" + url.PathEscape(email)
	body, status, err := c.doGet(ctx, endpoint, true)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		msg := extractErrorMessage(body)
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", ErrStealerLogsUnavailable, msg)
		}
		return nil, ErrStealerLogsUnavailable
	}
	if status != http.StatusOK {
		return nil, &APIError{StatusCode: status, Endpoint: "/stealerlogsbyemail", Message: extractErrorMessage(body)}
	}
	var out []string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode stealer logs for %s: %w", email, err)
	}
	return out, nil
}

func (c *Client) waitForSlot(ctx context.Context) error {
	c.mu.Lock()
	interval := c.minInterval
	last := c.lastReqTime
	c.mu.Unlock()

	if interval <= 0 || last.IsZero() {
		return nil
	}
	elapsed := time.Since(last)
	if elapsed < interval {
		if err := c.sleepFn(ctx, interval-elapsed); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) markRequestTime() {
	c.mu.Lock()
	c.lastReqTime = time.Now()
	c.mu.Unlock()
}

func (c *Client) doGet(ctx context.Context, path string, rateLimited bool) ([]byte, int, error) {
	fullURL := c.baseURL + path
	retries429 := 0
	retries5xx := 0

	for {
		if rateLimited {
			if err := c.waitForSlot(ctx); err != nil {
				return nil, 0, err
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return nil, 0, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("hibp-api-key", c.apiKey)
		req.Header.Set("user-agent", c.userAgent)
		req.Header.Set("accept", "application/json")

		if rateLimited {
			c.markRequestTime()
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, fmt.Errorf("request %s: %w", path, err)
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, resp.StatusCode, fmt.Errorf("read response from %s: %w", path, readErr)
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			retries429++
			if retries429 > maxRetries429 {
				return body, resp.StatusCode, &APIError{
					StatusCode: resp.StatusCode,
					Endpoint:   path,
					Message:    "rate limit exceeded after retries: " + extractErrorMessage(body),
				}
			}
			wait := parseRetryAfter(resp.Header.Get("Retry-After"))
			if c.onRateWait != nil {
				c.onRateWait(wait, retries429)
			}
			if err := c.sleepFn(ctx, wait); err != nil {
				return nil, resp.StatusCode, err
			}
			continue
		}

		if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
			retries5xx++
			if retries5xx <= maxRetries5xx {
				backoff := time.Duration(retries5xx) * time.Second
				if err := c.sleepFn(ctx, backoff); err != nil {
					return nil, resp.StatusCode, err
				}
				continue
			}
		}

		return body, resp.StatusCode, nil
	}
}

func parseRetryAfter(hdr string) time.Duration {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return 6 * time.Second
	}
	if secs, err := strconv.Atoi(hdr); err == nil && secs > 0 {
		return time.Duration(secs)*time.Second + time.Second
	}
	if t, err := http.ParseTime(hdr); err == nil {
		if d := time.Until(t); d > 0 {
			return d + time.Second
		}
	}
	return 6 * time.Second
}

func extractErrorMessage(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return ""
	}
	var payload struct {
		Message string `json:"message"`
		Title   string `json:"title"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		if payload.Message != "" {
			return payload.Message
		}
		if payload.Title != "" {
			return payload.Title
		}
	}
	if len(trimmed) > 200 {
		return trimmed[:200] + "..."
	}
	return trimmed
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
