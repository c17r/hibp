package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hibp/internal/hibp"
	"hibp/internal/report"
)

func TestEndToEndCLIFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "paid-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Invalid key"}`))
			return
		}
		switch r.URL.Path {
		case "/subscription/status":
			_, _ = w.Write([]byte(`{"SubscriptionName":"Pro 1","Rpm":100,"IncludesStealerLogs":true}`))
		case "/breachedaccount/alice@example.com":
			_, _ = w.Write([]byte(`[{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","PwnCount":152445165,"Description":"In October 2013, <a href=\"https://adobe.com\">Adobe</a> leaked 153M records.","IsVerified":true,"DataClasses":["Email addresses","Passwords"]}]`))
		case "/pasteaccount/alice@example.com":
			_, _ = w.Write([]byte(`[{"Source":"Pastebin","Id":"xyz123","Title":"Leak","Date":"2020-05-01T00:00:00Z","EmailCount":42}]`))
		case "/stealerlogsbyemail/alice@example.com":
			_, _ = w.Write([]byte(`["example.org"]`))
		case "/breachedaccount/bob@example.com":
			w.WriteHeader(http.StatusNotFound)
		case "/pasteaccount/bob@example.com":
			w.WriteHeader(http.StatusNotFound)
		case "/stealerlogsbyemail/bob@example.com":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Domain not verified"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	dataFile := filepath.Join(tmp, "shared", "hibp-data.json")
	cfgFile := filepath.Join(tmp, "local-config.json")

	fixedNow := time.Date(2026, 3, 1, 15, 0, 0, 0, time.UTC)

	run := func(stdin string, args ...string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		app := &App{
			In:          strings.NewReader(stdin),
			Out:         &outBuf,
			Err:         &errBuf,
			Version:     "test",
			Now:         func() time.Time { return fixedNow },
			IsStdoutTTY: func() bool { return false },
			IsStderrTTY: func() bool { return false },
			IsStdinTTY:  func() bool { return false },
			NewHIBPClient: func(apiKey, baseURL string, onRateWait func(time.Duration, int)) *hibp.Client {
				return hibp.NewClient(
					apiKey,
					hibp.WithBaseURL(srv.URL),
					hibp.WithMinInterval(0),
					hibp.WithSleepFunc(func(ctx context.Context, d time.Duration) error { return nil }),
				)
			},
		}
		fullArgs := append([]string{"--config", cfgFile, "--data", dataFile}, args...)
		code := app.Run(context.Background(), fullArgs)
		return code, outBuf.String(), errBuf.String()
	}

	// 1. Configure API key and verify output clearly shows values (masked for api-key)
	code, out, errOut := run("", "config", "set", "api-key", "paid-key")
	if code != 0 {
		t.Fatalf("config set failed (%d): %s", code, errOut)
	}
	if strings.Contains(out, "paid-key") || !strings.HasPrefix(out, "Config file: "+cfgFile+"\nSet api-key =") {
		t.Fatalf("unexpected api-key output: %q", out)
	}
	code, out, errOut = run("", "config", "set", "data-file", dataFile)
	if code != 0 {
		t.Fatalf("config set data-file failed (%d): %s", code, errOut)
	}
	wantDataOut := "Config file: " + cfgFile + "\nSet data-file = " + dataFile + "\n"
	if out != wantDataOut {
		t.Fatalf("unexpected data-file output:\ngot:  %q\nwant: %q", out, wantDataOut)
	}

	// 2. Add people & multiple emails
	if code, _, errOut := run("", "person", "add", "Alice", "alice@example.com"); code != 0 {
		t.Fatalf("person add Alice failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("", "email", "add", "Alice", "alice2@example.com"); code != 0 {
		t.Fatalf("email add failed (%d): %s", code, errOut)
	}
	if code, _, errOut := run("", "person", "add", "Bob", "bob@example.com"); code != 0 {
		t.Fatalf("person add Bob failed (%d): %s", code, errOut)
	}

	// 3. First check discovers 3 items for Alice (breach, paste, stealer log) and 0 for Bob
	code, out, errOut = run("", "check", "--format", "json", "--fail-on-findings")
	if code != ExitFindings {
		t.Fatalf("expected exit code 2 (--fail-on-findings), got %d; stderr=%s", code, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode check JSON: %v\noutput: %s", err, out)
	}
	if rep.TotalFindings != 3 || rep.TotalNew != 3 {
		t.Fatalf("expected 3 findings (3 new), got total=%d new=%d", rep.TotalFindings, rep.TotalNew)
	}

	// Grab finding IDs
	var ids []string
	for _, p := range rep.People {
		for _, em := range p.Emails {
			for _, it := range em.Findings {
				ids = append(ids, it.Finding.ID)
			}
		}
	}
	if len(ids) != 3 {
		t.Fatalf("expected 3 finding IDs, got %v", ids)
	}

	// 4. Second check without ack still reports all 3 unacknowledged items (0 new)
	code, out, errOut = run("", "check", "--format", "json")
	if code != ExitOK {
		t.Fatalf("second check failed (%d): %s", code, errOut)
	}
	var rep2 report.Report
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatal(err)
	}
	if rep2.TotalFindings != 3 || rep2.TotalNew != 0 {
		t.Fatalf("expected 3 persistent unacknowledged findings (0 new), got total=%d new=%d", rep2.TotalFindings, rep2.TotalNew)
	}

	// 5. Acknowledge one item by prefix with a note (flag after positional arg!)
	code, out, errOut = run("", "ack", ids[0][:5], "--note", "Password changed")
	if code != ExitOK {
		t.Fatalf("ack failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Acknowledged") {
		t.Fatalf("unexpected ack output: %s", out)
	}

	// 6. Report now shows 2 unacknowledged findings
	code, out, _ = run("", "report", "--format", "json")
	if code != ExitOK {
		t.Fatalf("report failed: %d", code)
	}
	var rep3 report.Report
	_ = json.Unmarshal([]byte(out), &rep3)
	if rep3.TotalFindings != 2 {
		t.Fatalf("expected 2 remaining unacknowledged findings, got %d", rep3.TotalFindings)
	}

	// 7. Interactive ack: 'y' on first remaining item, 'c' + note on second remaining item
	code, out, errOut = run("y\nc\nHandled stealer log\n", "ack")
	if code != ExitOK {
		t.Fatalf("interactive ack failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Acknowledged 2 item(s)") {
		t.Fatalf("expected 2 interactive acks, got:\n%s", out)
	}

	// 8. Quiet check (-q and --quiet) produces empty stdout & stderr and exit 0
	code, out, errOut = run("", "check", "-q", "--fail-on-findings")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("expected clean -q check (code=0, empty output), got code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = run("", "check", "--quiet", "--fail-on-findings")
	if code != ExitOK || out != "" || errOut != "" {
		t.Fatalf("expected clean --quiet check (code=0, empty output), got code=%d out=%q err=%q", code, out, errOut)
	}

	// 9. Unack restores the Adobe breach, then interactive ack supports 'd' for full description
	code, _, errOut = run("", "unack", ids[0])
	if code != ExitOK {
		t.Fatalf("unack failed (%d): %s", code, errOut)
	}
	code, out, _ = run("", "report", "--format", "json")
	var rep4 report.Report
	_ = json.Unmarshal([]byte(out), &rep4)
	if rep4.TotalFindings != 1 {
		t.Fatalf("expected 1 finding after unack, got %d", rep4.TotalFindings)
	}

	// Quiet check with unacknowledged findings outputs the report (and no stderr noise)
	code, out, errOut = run("", "check", "-q")
	if code != ExitOK || !strings.Contains(out, "Adobe") || errOut != "" {
		t.Fatalf("expected -q check to report unacknowledged finding with empty stderr, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Press 'd' to inspect full description, then 'n' to skip
	code, out, errOut = run("d\nn\n", "ack")
	if code != ExitOK {
		t.Fatalf("interactive ack with details failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Adobe leaked 153M records.") || !strings.Contains(out, "Acknowledged 0 item(s)") {
		t.Fatalf("expected full description and 0 acks, got:\n%s", out)
	}

	// Passing --details prints full description automatically before prompting
	code, out, errOut = run("y\n", "ack", "--details")
	if code != ExitOK {
		t.Fatalf("interactive ack --details failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "Adobe leaked 153M records.") || !strings.Contains(out, "Acknowledged 1 item(s)") {
		t.Fatalf("expected automatic full description and 1 ack, got:\n%s", out)
	}
}
