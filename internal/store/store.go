package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = 1

type FindingKind string

const (
	KindBreach     FindingKind = "breach"
	KindPaste      FindingKind = "paste"
	KindStealerLog FindingKind = "stealer_log"
)

type Data struct {
	Version  int                   `json:"version"`
	People   []Person              `json:"people"`
	Emails   map[string]*EmailMeta `json:"emails,omitempty"`
	Findings []Finding             `json:"findings"`
}

type Person struct {
	Name   string   `json:"name"`
	Emails []string `json:"emails"`
}

type EmailMeta struct {
	LastCheckedAt   *time.Time `json:"last_checked_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	StealerLogNote  string     `json:"stealer_log_note,omitempty"`
}

type Finding struct {
	ID             string             `json:"id"`
	Email          string             `json:"email"`
	Kind           FindingKind        `json:"kind"`
	ExternalID     string             `json:"external_id"`
	FirstSeenAt    time.Time          `json:"first_seen_at"`
	LastSeenAt     time.Time          `json:"last_seen_at"`
	AcknowledgedAt *time.Time         `json:"acknowledged_at,omitempty"`
	AckNote        string             `json:"ack_note,omitempty"`
	Breach         *BreachDetails     `json:"breach,omitempty"`
	Paste          *PasteDetails      `json:"paste,omitempty"`
	StealerLog     *StealerLogDetails `json:"stealer_log,omitempty"`
}

type BreachDetails struct {
	Name               string   `json:"name"`
	Title              string   `json:"title"`
	Domain             string   `json:"domain,omitempty"`
	BreachDate         string   `json:"breach_date,omitempty"`
	AddedDate          string   `json:"added_date,omitempty"`
	ModifiedDate       string   `json:"modified_date,omitempty"`
	PwnCount           int64    `json:"pwn_count,omitempty"`
	Description        string   `json:"description,omitempty"`
	DataClasses        []string `json:"data_classes,omitempty"`
	IsVerified         bool     `json:"is_verified"`
	IsFabricated       bool     `json:"is_fabricated"`
	IsSensitive        bool     `json:"is_sensitive"`
	IsRetired          bool     `json:"is_retired"`
	IsSpamList         bool     `json:"is_spam_list"`
	IsMalware          bool     `json:"is_malware"`
	IsStealerLog       bool     `json:"is_stealer_log"`
	IsSubscriptionFree bool     `json:"is_subscription_free"`
}

type PasteDetails struct {
	Source     string `json:"source"`
	ID         string `json:"id"`
	Title      string `json:"title,omitempty"`
	Date       string `json:"date,omitempty"`
	EmailCount int    `json:"email_count,omitempty"`
}

type StealerLogDetails struct {
	Domain string `json:"domain"`
}

func New() *Data {
	return &Data{
		Version:  SchemaVersion,
		People:   []Person{},
		Emails:   map[string]*EmailMeta{},
		Findings: []Finding{},
	}
}

func Load(path string) (*Data, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return nil, fmt.Errorf("read data file %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return New(), nil
	}

	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("parse data file %s: %w", path, err)
	}
	if d.Version == 0 {
		d.Version = SchemaVersion
	}
	if d.Version > SchemaVersion {
		return nil, fmt.Errorf("data file %s has unsupported schema version %d (max supported %d)", path, d.Version, SchemaVersion)
	}
	if d.People == nil {
		d.People = []Person{}
	}
	if d.Emails == nil {
		d.Emails = map[string]*EmailMeta{}
	}
	if d.Findings == nil {
		d.Findings = []Finding{}
	}
	return &d, nil
}

// Save writes the data file atomically using a temporary file in the same
// directory so shared/cloud-synced drives never observe a half-written file.
func (d *Data) Save(path string) error {
	d.normalize()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create data directory %s: %w", dir, err)
	}

	encoded, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("encode data: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(dir, ".hibp-data-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		// Some shared filesystems (e.g. SMB/FAT) don't support chmod; ignore non-fatal chmod error.
		_ = err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp data file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp data file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp data file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace data file %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func (d *Data) normalize() {
	if d.Version == 0 {
		d.Version = SchemaVersion
	}
	for i := range d.People {
		seen := make(map[string]struct{}, len(d.People[i].Emails))
		cleaned := make([]string, 0, len(d.People[i].Emails))
		for _, e := range d.People[i].Emails {
			norm := NormalizeEmail(e)
			if norm == "" {
				continue
			}
			if _, ok := seen[norm]; ok {
				continue
			}
			seen[norm] = struct{}{}
			cleaned = append(cleaned, norm)
		}
		sort.Strings(cleaned)
		d.People[i].Emails = cleaned
	}
	sort.Slice(d.People, func(i, j int) bool {
		li, lj := strings.ToLower(d.People[i].Name), strings.ToLower(d.People[j].Name)
		if li != lj {
			return li < lj
		}
		return d.People[i].Name < d.People[j].Name
	})
	sort.Slice(d.Findings, func(i, j int) bool {
		a, b := d.Findings[i], d.Findings[j]
		if a.Email != b.Email {
			return a.Email < b.Email
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ExternalID != b.ExternalID {
			return a.ExternalID < b.ExternalID
		}
		return a.ID < b.ID
	})
}

func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func ValidateEmail(raw string) (string, error) {
	email := NormalizeEmail(raw)
	if email == "" {
		return "", errors.New("email address cannot be empty")
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return "", fmt.Errorf("invalid email address %q: contains whitespace", raw)
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("invalid email address %q", raw)
	}
	domain := parts[1]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("invalid email domain in %q", raw)
	}
	return email, nil
}

func ComputeFindingID(email string, kind FindingKind, externalID string) string {
	h := sha256.Sum256([]byte(NormalizeEmail(email) + "\x00" + string(kind) + "\x00" + externalID))
	return hex.EncodeToString(h[:])[:8]
}

func (f Finding) IsAcknowledged() bool {
	return f.AcknowledgedAt != nil && !f.AcknowledgedAt.IsZero()
}

func (f Finding) DisplayName() string {
	switch f.Kind {
	case KindBreach:
		if f.Breach != nil && f.Breach.Title != "" {
			return f.Breach.Title
		}
	case KindPaste:
		if f.Paste != nil {
			if f.Paste.Title != "" {
				return fmt.Sprintf("%s:%s (%s)", f.Paste.Source, f.Paste.ID, f.Paste.Title)
			}
			return fmt.Sprintf("%s:%s", f.Paste.Source, f.Paste.ID)
		}
	case KindStealerLog:
		if f.StealerLog != nil && f.StealerLog.Domain != "" {
			return f.StealerLog.Domain
		}
	}
	return f.ExternalID
}

func (d *Data) FindPerson(name string) (*Person, int) {
	needle := strings.ToLower(strings.TrimSpace(name))
	for i := range d.People {
		if strings.ToLower(d.People[i].Name) == needle {
			return &d.People[i], i
		}
	}
	return nil, -1
}

func (d *Data) AddPerson(name string, emails ...string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("person name cannot be empty")
	}
	if _, idx := d.FindPerson(trimmed); idx >= 0 {
		return fmt.Errorf("person %q already exists", trimmed)
	}
	validEmails := make([]string, 0, len(emails))
	seen := make(map[string]struct{}, len(emails))
	for _, raw := range emails {
		em, err := ValidateEmail(raw)
		if err != nil {
			return err
		}
		if _, ok := seen[em]; !ok {
			seen[em] = struct{}{}
			validEmails = append(validEmails, em)
		}
	}
	sort.Strings(validEmails)
	d.People = append(d.People, Person{
		Name:   trimmed,
		Emails: validEmails,
	})
	d.normalize()
	return nil
}

func (d *Data) RenamePerson(oldName, newName string) error {
	p, idx := d.FindPerson(oldName)
	if idx < 0 {
		return fmt.Errorf("person %q not found", oldName)
	}
	trimmed := strings.TrimSpace(newName)
	if trimmed == "" {
		return errors.New("new name cannot be empty")
	}
	if _, other := d.FindPerson(trimmed); other >= 0 && other != idx {
		return fmt.Errorf("person %q already exists", trimmed)
	}
	p.Name = trimmed
	d.normalize()
	return nil
}

func (d *Data) RemovePerson(name string, purgeOrphanedFindings bool) error {
	_, idx := d.FindPerson(name)
	if idx < 0 {
		return fmt.Errorf("person %q not found", name)
	}
	d.People = append(d.People[:idx], d.People[idx+1:]...)

	if purgeOrphanedFindings {
		tracked := make(map[string]struct{})
		for _, em := range d.AllTrackedEmails() {
			tracked[em] = struct{}{}
		}
		kept := d.Findings[:0]
		for _, f := range d.Findings {
			if _, ok := tracked[f.Email]; ok {
				kept = append(kept, f)
			}
		}
		d.Findings = kept
		for em := range d.Emails {
			if _, ok := tracked[em]; !ok {
				delete(d.Emails, em)
			}
		}
	}
	d.normalize()
	return nil
}

func (d *Data) AddEmails(personName string, rawEmails ...string) ([]string, error) {
	p, idx := d.FindPerson(personName)
	if idx < 0 {
		return nil, fmt.Errorf("person %q not found", personName)
	}
	if len(rawEmails) == 0 {
		return nil, errors.New("at least one email address is required")
	}

	existing := make(map[string]struct{}, len(p.Emails))
	for _, em := range p.Emails {
		existing[NormalizeEmail(em)] = struct{}{}
	}

	var added []string
	for _, raw := range rawEmails {
		em, err := ValidateEmail(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := existing[em]; ok {
			continue
		}
		existing[em] = struct{}{}
		p.Emails = append(p.Emails, em)
		added = append(added, em)
	}
	d.normalize()
	return added, nil
}

func (d *Data) RemoveEmails(personName string, purgeOrphanedFindings bool, rawEmails ...string) ([]string, error) {
	p, idx := d.FindPerson(personName)
	if idx < 0 {
		return nil, fmt.Errorf("person %q not found", personName)
	}
	if len(rawEmails) == 0 {
		return nil, errors.New("at least one email address is required")
	}

	toRemove := make(map[string]struct{}, len(rawEmails))
	for _, raw := range rawEmails {
		toRemove[NormalizeEmail(raw)] = struct{}{}
	}

	var removed []string
	kept := make([]string, 0, len(p.Emails))
	for _, em := range p.Emails {
		norm := NormalizeEmail(em)
		if _, ok := toRemove[norm]; ok {
			removed = append(removed, norm)
			continue
		}
		kept = append(kept, norm)
	}
	p.Emails = kept

	if purgeOrphanedFindings && len(removed) > 0 {
		tracked := make(map[string]struct{})
		for _, em := range d.AllTrackedEmails() {
			tracked[em] = struct{}{}
		}
		keptFindings := d.Findings[:0]
		for _, f := range d.Findings {
			if _, ok := tracked[f.Email]; ok {
				keptFindings = append(keptFindings, f)
			}
		}
		d.Findings = keptFindings
		for em := range d.Emails {
			if _, ok := tracked[em]; !ok {
				delete(d.Emails, em)
			}
		}
	}

	d.normalize()
	return removed, nil
}

func (d *Data) AllTrackedEmails() []string {
	seen := make(map[string]struct{})
	for _, p := range d.People {
		for _, em := range p.Emails {
			norm := NormalizeEmail(em)
			if norm != "" {
				seen[norm] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for em := range seen {
		out = append(out, em)
	}
	sort.Strings(out)
	return out
}

func (d *Data) PeopleForEmail(email string) []string {
	target := NormalizeEmail(email)
	var names []string
	for _, p := range d.People {
		for _, em := range p.Emails {
			if NormalizeEmail(em) == target {
				names = append(names, p.Name)
				break
			}
		}
	}
	return names
}

func (d *Data) SetEmailChecked(email string, checkedAt time.Time, checkErr string, stealerNote string) {
	norm := NormalizeEmail(email)
	if d.Emails == nil {
		d.Emails = map[string]*EmailMeta{}
	}
	meta := d.Emails[norm]
	if meta == nil {
		meta = &EmailMeta{}
		d.Emails[norm] = meta
	}
	if checkErr == "" {
		t := checkedAt.UTC()
		meta.LastCheckedAt = &t
		meta.LastError = ""
	} else {
		meta.LastError = checkErr
	}
	if stealerNote != "" {
		meta.StealerLogNote = stealerNote
	} else if checkErr == "" {
		meta.StealerLogNote = ""
	}
}

// UpsertFinding inserts or updates a finding keyed by (Email, Kind, ExternalID).
// Existing FirstSeenAt, AcknowledgedAt, and AckNote are preserved on update.
func (d *Data) UpsertFinding(incoming Finding, now time.Time) (isNew bool, id string) {
	incoming.Email = NormalizeEmail(incoming.Email)
	nowUTC := now.UTC()

	for i := range d.Findings {
		f := &d.Findings[i]
		if f.Email == incoming.Email && f.Kind == incoming.Kind && f.ExternalID == incoming.ExternalID {
			f.LastSeenAt = nowUTC
			if incoming.Breach != nil {
				f.Breach = incoming.Breach
			}
			if incoming.Paste != nil {
				f.Paste = incoming.Paste
			}
			if incoming.StealerLog != nil {
				f.StealerLog = incoming.StealerLog
			}
			return false, f.ID
		}
	}

	id = d.allocateID(incoming.Email, incoming.Kind, incoming.ExternalID)
	incoming.ID = id
	incoming.FirstSeenAt = nowUTC
	incoming.LastSeenAt = nowUTC
	d.Findings = append(d.Findings, incoming)
	return true, id
}

func (d *Data) allocateID(email string, kind FindingKind, externalID string) string {
	fullHash := sha256.Sum256([]byte(NormalizeEmail(email) + "\x00" + string(kind) + "\x00" + externalID))
	fullHex := hex.EncodeToString(fullHash[:])
	for length := 8; length <= len(fullHex); length += 2 {
		candidate := fullHex[:length]
		collision := false
		for _, f := range d.Findings {
			if f.ID == candidate {
				collision = true
				break
			}
		}
		if !collision {
			return candidate
		}
	}
	return fullHex
}

func (d *Data) ResolveFindingID(prefix string) (*Finding, error) {
	needle := strings.ToLower(strings.TrimSpace(prefix))
	if needle == "" {
		return nil, errors.New("finding ID cannot be empty")
	}

	var exact *Finding
	var matches []*Finding
	for i := range d.Findings {
		f := &d.Findings[i]
		if strings.ToLower(f.ID) == needle {
			exact = f
			break
		}
		if len(needle) >= 4 && strings.HasPrefix(strings.ToLower(f.ID), needle) {
			matches = append(matches, f)
		}
	}
	if exact != nil {
		return exact, nil
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.ID
		}
		return nil, fmt.Errorf("ambiguous finding ID prefix %q (matches: %s)", prefix, strings.Join(ids, ", "))
	}
	return nil, fmt.Errorf("finding %q not found", prefix)
}

func (d *Data) Acknowledge(idPrefix, note string, now time.Time) (*Finding, bool, error) {
	f, err := d.ResolveFindingID(idPrefix)
	if err != nil {
		return nil, false, err
	}
	t := now.UTC()
	alreadyAcked := f.IsAcknowledged()
	if !alreadyAcked {
		f.AcknowledgedAt = &t
	}
	if strings.TrimSpace(note) != "" {
		f.AckNote = strings.TrimSpace(note)
	}
	return f, !alreadyAcked, nil
}

func (d *Data) Unacknowledge(idPrefix string) (*Finding, bool, error) {
	f, err := d.ResolveFindingID(idPrefix)
	if err != nil {
		return nil, false, err
	}
	if !f.IsAcknowledged() {
		return f, false, nil
	}
	f.AcknowledgedAt = nil
	f.AckNote = ""
	return f, true, nil
}
