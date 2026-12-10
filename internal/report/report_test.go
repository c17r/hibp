package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"hibp/internal/store"
)

func TestReportGroupingFilteringAndHTMLStripping(t *testing.T) {
	d := store.New()
	_ = d.AddPerson("Alice", "alice@example.com", "alice@work.com")
	_ = d.AddPerson("Bob", "bob@example.com")

	now := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)

	_, id1 := d.UpsertFinding(store.Finding{
		Email:      "alice@example.com",
		Kind:       store.KindBreach,
		ExternalID: "Adobe",
		Breach: &store.BreachDetails{
			Name:        "Adobe",
			Title:       "Adobe",
			BreachDate:  "2013-10-04",
			PwnCount:    152445165,
			IsVerified:  true,
			Description: `In October 2013, <a href="https://example.com">Adobe</a> suffered a breach &amp; leaked data.`,
			DataClasses: []string{"Email addresses", "Passwords"},
		},
	}, now)
	_, _ = d.UpsertFinding(store.Finding{
		Email:      "alice@work.com",
		Kind:       store.KindBreach,
		ExternalID: "SpamList1",
		Breach: &store.BreachDetails{
			Name:       "SpamList1",
			Title:      "Spam List One",
			BreachDate: "2022-01-01",
			IsVerified: false,
			IsSpamList: true,
			IsRetired:  true,
		},
	}, now)
	_, idAck := d.UpsertFinding(store.Finding{
		Email:      "bob@example.com",
		Kind:       store.KindStealerLog,
		ExternalID: "netflix.com",
		StealerLog: &store.StealerLogDetails{Domain: "netflix.com"},
	}, now)
	_, _, _ = d.Acknowledge(idAck, "Done", now)

	// Default report: includes unverified/spam/retired, excludes acknowledged.
	rep := Build(d, Filter{}, map[string]bool{id1: true}, nil, now)
	if rep.TotalFindings != 2 || rep.PeopleWithFindings != 1 || rep.TotalNew != 1 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}

	var buf bytes.Buffer
	if err := Render(&buf, rep, RenderOptions{Format: "text", Details: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"=== Alice ===",
		"alice@example.com",
		"alice@work.com",
		"[NEW]",
		"[UNVERIFIED]",
		"[SPAM LIST]",
		"[RETIRED]",
		"152,445,165",
		"Adobe suffered a breach & leaked data.",
		"No findings for: Bob",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nOutput:\n%s", want, out)
		}
	}

	// Filtering out spam/unverified/retired excludes SpamList1
	filtered := Build(d, Filter{ExcludeSpam: true}, nil, nil, now)
	if filtered.TotalFindings != 1 {
		t.Fatalf("expected 1 finding when excluding spam, got %d", filtered.TotalFindings)
	}

	// Quiet mode produces no output when 0 findings
	bobOnly := Build(d, Filter{Person: "Bob"}, nil, nil, now)
	var quietBuf bytes.Buffer
	if err := Render(&quietBuf, bobOnly, RenderOptions{Format: "text", Quiet: true}); err != nil {
		t.Fatal(err)
	}
	if quietBuf.Len() != 0 {
		t.Fatalf("expected empty output in quiet mode, got %q", quietBuf.String())
	}
}
