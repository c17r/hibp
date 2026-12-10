package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPeopleAndEmailManagement(t *testing.T) {
	d := New()

	if err := d.AddPerson("Alice", "Alice@Example.com", "alice@work.com", "alice@example.com"); err != nil {
		t.Fatalf("AddPerson failed: %v", err)
	}
	if err := d.AddPerson("alice"); err == nil {
		t.Fatal("expected duplicate case-insensitive person to fail")
	}
	if err := d.AddPerson("Bob", "invalid-email"); err == nil {
		t.Fatal("expected invalid email to fail")
	}
	if err := d.AddPerson("Bob"); err != nil {
		t.Fatalf("AddPerson Bob failed: %v", err)
	}

	added, err := d.AddEmails("bob", "bob@example.com", "BOB@example.com")
	if err != nil {
		t.Fatalf("AddEmails failed: %v", err)
	}
	if len(added) != 1 || added[0] != "bob@example.com" {
		t.Fatalf("unexpected added emails: %v", added)
	}

	all := d.AllTrackedEmails()
	if len(all) != 3 {
		t.Fatalf("expected 3 unique tracked emails, got %v", all)
	}

	if err := d.RenamePerson("bob", "Robert"); err != nil {
		t.Fatalf("RenamePerson failed: %v", err)
	}
	if p, idx := d.FindPerson("Robert"); idx < 0 || p.Name != "Robert" {
		t.Fatalf("expected Robert after rename, got idx=%d", idx)
	}

	removed, err := d.RemoveEmails("Alice", false, "alice@work.com")
	if err != nil || len(removed) != 1 {
		t.Fatalf("RemoveEmails failed: removed=%v err=%v", removed, err)
	}
}

func TestFindingLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hibp-data.json")

	d := New()
	if err := d.AddPerson("Alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	isNew, id := d.UpsertFinding(Finding{
		Email:      "alice@example.com",
		Kind:       KindBreach,
		ExternalID: "Adobe",
		Breach: &BreachDetails{
			Name:        "Adobe",
			Title:       "Adobe",
			BreachDate:  "2013-10-04",
			IsVerified:  true,
			DataClasses: []string{"Email addresses", "Passwords"},
		},
	}, t1)
	if !isNew || len(id) != 8 {
		t.Fatalf("expected new 8-char ID, got isNew=%v id=%q", isNew, id)
	}

	// Acknowledge via 4-char prefix
	t2 := t1.Add(2 * time.Hour)
	f, changed, err := d.Acknowledge(id[:4], "Rotated password", t2)
	if err != nil || !changed || !f.IsAcknowledged() || f.AckNote != "Rotated password" {
		t.Fatalf("Acknowledge failed: f=%+v changed=%v err=%v", f, changed, err)
	}

	// Re-upserting on next check must preserve FirstSeenAt, AcknowledgedAt, and AckNote while updating metadata.
	t3 := t2.Add(24 * time.Hour)
	isNew2, id2 := d.UpsertFinding(Finding{
		Email:      "alice@example.com",
		Kind:       KindBreach,
		ExternalID: "Adobe",
		Breach: &BreachDetails{
			Name:        "Adobe",
			Title:       "Adobe Updated",
			BreachDate:  "2013-10-04",
			IsVerified:  true,
			PwnCount:    152445165,
			DataClasses: []string{"Email addresses", "Passwords", "Usernames"},
		},
	}, t3)
	if isNew2 || id2 != id {
		t.Fatalf("expected existing finding %s, got isNew=%v id=%s", id, isNew2, id2)
	}

	if err := d.Save(path); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(reloaded.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(reloaded.Findings))
	}
	rf := reloaded.Findings[0]
	if !rf.IsAcknowledged() || rf.AckNote != "Rotated password" {
		t.Fatalf("acknowledgment lost after reload: %+v", rf)
	}
	if !rf.FirstSeenAt.Equal(t1) || !rf.LastSeenAt.Equal(t3) {
		t.Fatalf("timestamps wrong: first=%v last=%v", rf.FirstSeenAt, rf.LastSeenAt)
	}
	if rf.Breach.Title != "Adobe Updated" || rf.Breach.PwnCount != 152445165 {
		t.Fatalf("metadata not updated: %+v", rf.Breach)
	}

	// Unacknowledge
	uf, changed, err := reloaded.Unacknowledge(id)
	if err != nil || !changed || uf.IsAcknowledged() || uf.AckNote != "" {
		t.Fatalf("Unacknowledge failed: f=%+v changed=%v err=%v", uf, changed, err)
	}
}
