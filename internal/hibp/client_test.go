package hibp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientEndpointsAndRetry429(t *testing.T) {
	var breachAttempts int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Access denied due to invalid hibp-api-key."}`))
			return
		}
		if r.Header.Get("user-agent") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		switch r.URL.Path {
		case "/subscription/status":
			_, _ = w.Write([]byte(`{"SubscriptionName":"Pro 1","Rpm":50,"IncludesStealerLogs":true}`))
		case "/breachedaccount/alice@example.com":
			if r.URL.Query().Get("truncateResponse") != "false" || r.URL.Query().Get("includeUnverified") != "true" {
				t.Errorf("unexpected query params: %s", r.URL.RawQuery)
			}
			if atomic.AddInt32(&breachAttempts, 1) == 1 {
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"message":"Rate limit is exceeded."}`))
				return
			}
			_, _ = w.Write([]byte(`[{"Name":"Adobe","Title":"Adobe","BreachDate":"2013-10-04","IsVerified":true,"DataClasses":["Email addresses","Passwords"]}]`))
		case "/pasteaccount/alice@example.com":
			_, _ = w.Write([]byte(`[{"Source":"Pastebin","Id":"8Q0BvKD8","Title":"Dump","Date":"2014-03-04T19:14:54Z","EmailCount":139}]`))
		case "/stealerlogsbyemail/alice@example.com":
			_, _ = w.Write([]byte(`["netflix.com","spotify.com"]`))
		case "/stealerlogsbyemail/unverified@gmail.com":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Domain not verified"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var waited []time.Duration
	client := NewClient(
		"test-key",
		WithBaseURL(srv.URL),
		WithMinInterval(0),
		WithSleepFunc(func(ctx context.Context, d time.Duration) error {
			waited = append(waited, d)
			return nil
		}),
	)

	ctx := context.Background()

	sub, err := client.SubscriptionStatus(ctx)
	if err != nil {
		t.Fatalf("SubscriptionStatus failed: %v", err)
	}
	if sub.SubscriptionName != "Pro 1" || sub.Rpm != 50 || !sub.IncludesStealerLogs {
		t.Fatalf("unexpected subscription: %+v", sub)
	}

	breaches, err := client.BreachesForAccount(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("BreachesForAccount failed: %v", err)
	}
	if len(breaches) != 1 || breaches[0].Name != "Adobe" {
		t.Fatalf("unexpected breaches: %+v", breaches)
	}
	if len(waited) != 1 || waited[0] != 3*time.Second {
		t.Fatalf("expected 3s Retry-After+1s wait, got %v", waited)
	}

	pastes, err := client.PastesForAccount(ctx, "alice@example.com")
	if err != nil || len(pastes) != 1 || pastes[0].ID != "8Q0BvKD8" {
		t.Fatalf("unexpected pastes: %+v err=%v", pastes, err)
	}

	logs, err := client.StealerLogsForEmail(ctx, "alice@example.com")
	if err != nil || len(logs) != 2 || logs[0] != "netflix.com" {
		t.Fatalf("unexpected stealer logs: %+v err=%v", logs, err)
	}

	// 403 on stealer logs returns sentinel ErrStealerLogsUnavailable
	_, err = client.StealerLogsForEmail(ctx, "unverified@gmail.com")
	if !errors.Is(err, ErrStealerLogsUnavailable) {
		t.Fatalf("expected ErrStealerLogsUnavailable, got %v", err)
	}

	// 404 returns empty slice, nil error
	none, err := client.BreachesForAccount(ctx, "clean@example.com")
	if err != nil || len(none) != 0 {
		t.Fatalf("expected empty result for 404, got %+v err=%v", none, err)
	}
}
