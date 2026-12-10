package report

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hibp/internal/store"
)

type Filter struct {
	Person              string
	Email               string
	IncludeAcknowledged bool
	OnlyAcknowledged    bool
	ExcludeUnverified   bool
	ExcludeSpam         bool
	ExcludeRetired      bool
	ExcludePastes       bool
	ExcludeStealerLogs  bool
}

type RenderOptions struct {
	Format  string // "text" or "json"
	Color   bool
	Details bool
	Compact bool
	Quiet   bool
}

type EmailCheckError struct {
	Email string `json:"email"`
	Error string `json:"error"`
}

type Report struct {
	GeneratedAt        time.Time         `json:"generated_at"`
	People             []PersonReport    `json:"people"`
	TotalFindings      int               `json:"total_findings"`
	TotalNew           int               `json:"total_new"`
	PeopleWithFindings int               `json:"people_with_findings"`
	TotalPeople        int               `json:"total_people"`
	TotalEmails        int               `json:"total_emails"`
	CheckErrors        []EmailCheckError `json:"check_errors,omitempty"`
}

type PersonReport struct {
	Name         string        `json:"name"`
	Emails       []EmailReport `json:"emails"`
	FindingCount int           `json:"finding_count"`
	NewCount     int           `json:"new_count"`
}

type EmailReport struct {
	Email          string        `json:"email"`
	Findings       []FindingItem `json:"findings"`
	LastCheckedAt  *time.Time    `json:"last_checked_at,omitempty"`
	LastError      string        `json:"last_error,omitempty"`
	StealerLogNote string        `json:"stealer_log_note,omitempty"`
}

type FindingItem struct {
	Finding store.Finding `json:"finding"`
	IsNew   bool          `json:"is_new,omitempty"`
}

func MatchesFilter(f store.Finding, filter Filter) bool {
	if filter.OnlyAcknowledged {
		if !f.IsAcknowledged() {
			return false
		}
	} else if !filter.IncludeAcknowledged {
		if f.IsAcknowledged() {
			return false
		}
	}

	if filter.Email != "" && !strings.EqualFold(f.Email, strings.TrimSpace(filter.Email)) {
		return false
	}

	switch f.Kind {
	case store.KindBreach:
		if f.Breach != nil {
			if filter.ExcludeUnverified && !f.Breach.IsVerified {
				return false
			}
			if filter.ExcludeSpam && f.Breach.IsSpamList {
				return false
			}
			if filter.ExcludeRetired && f.Breach.IsRetired {
				return false
			}
		}
	case store.KindPaste:
		if filter.ExcludePastes {
			return false
		}
	case store.KindStealerLog:
		if filter.ExcludeStealerLogs {
			return false
		}
	}

	return true
}

func Build(data *store.Data, filter Filter, newIDs map[string]bool, checkErrors []EmailCheckError, now time.Time) *Report {
	byEmail := make(map[string][]FindingItem)
	for _, f := range data.Findings {
		if !MatchesFilter(f, filter) {
			continue
		}
		item := FindingItem{
			Finding: f,
			IsNew:   newIDs != nil && newIDs[f.ID],
		}
		byEmail[f.Email] = append(byEmail[f.Email], item)
	}

	// Sort each email's findings: breaches (newest first), then pastes (newest first), then stealer logs (alphabetical).
	for em := range byEmail {
		items := byEmail[em]
		sort.Slice(items, func(i, j int) bool {
			a, b := items[i].Finding, items[j].Finding
			if kindRank(a.Kind) != kindRank(b.Kind) {
				return kindRank(a.Kind) < kindRank(b.Kind)
			}
			da, db := findingSortDate(a), findingSortDate(b)
			if da != db {
				return da > db // newest first
			}
			return strings.ToLower(a.DisplayName()) < strings.ToLower(b.DisplayName())
		})
		byEmail[em] = items
	}

	rep := &Report{
		GeneratedAt: now.UTC(),
		People:      []PersonReport{},
		CheckErrors: checkErrors,
	}

	uniqueEmails := make(map[string]struct{})
	uniqueFindingIDs := make(map[string]struct{})
	uniqueNewIDs := make(map[string]struct{})

	personNeedle := strings.ToLower(strings.TrimSpace(filter.Person))
	emailNeedle := store.NormalizeEmail(filter.Email)

	for _, p := range data.People {
		if personNeedle != "" && strings.ToLower(p.Name) != personNeedle {
			continue
		}

		pr := PersonReport{
			Name:   p.Name,
			Emails: []EmailReport{},
		}

		for _, em := range p.Emails {
			if emailNeedle != "" && em != emailNeedle {
				continue
			}
			uniqueEmails[em] = struct{}{}
			items := byEmail[em]
			er := EmailReport{
				Email:    em,
				Findings: items,
			}
			if meta := data.Emails[em]; meta != nil {
				er.LastCheckedAt = meta.LastCheckedAt
				er.LastError = meta.LastError
				er.StealerLogNote = meta.StealerLogNote
			}
			for _, it := range items {
				pr.FindingCount++
				uniqueFindingIDs[it.Finding.ID] = struct{}{}
				if it.IsNew {
					pr.NewCount++
					uniqueNewIDs[it.Finding.ID] = struct{}{}
				}
			}
			pr.Emails = append(pr.Emails, er)
		}

		if pr.FindingCount > 0 {
			rep.PeopleWithFindings++
		}
		rep.People = append(rep.People, pr)
	}

	rep.TotalPeople = len(rep.People)
	rep.TotalEmails = len(uniqueEmails)
	rep.TotalFindings = len(uniqueFindingIDs)
	rep.TotalNew = len(uniqueNewIDs)
	return rep
}

func Render(w io.Writer, rep *Report, opts RenderOptions) error {
	if strings.EqualFold(opts.Format, "json") {
		if opts.Quiet && rep.TotalFindings == 0 && len(rep.CheckErrors) == 0 {
			return nil
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	if opts.Quiet && rep.TotalFindings == 0 && len(rep.CheckErrors) == 0 {
		return nil
	}

	c := newStyler(opts.Color)

	if rep.TotalPeople == 0 {
		fmt.Fprintln(w, "No people tracked yet. Add one with: hibp person add \"Alice\" alice@example.com")
		return nil
	}

	if rep.TotalFindings == 0 {
		fmt.Fprintf(w, "%s (%d person(s), %d email(s)).\n",
			c.green("No unacknowledged findings"),
			rep.TotalPeople,
			rep.TotalEmails,
		)
		renderErrors(w, rep.CheckErrors, c)
		return nil
	}

	var cleanPeople []string
	firstSection := true
	for _, p := range rep.People {
		if p.FindingCount == 0 {
			cleanPeople = append(cleanPeople, p.Name)
			continue
		}
		if !firstSection {
			fmt.Fprintln(w)
		}
		firstSection = false

		headerSuffix := fmt.Sprintf("(%d item(s)", p.FindingCount)
		if p.NewCount > 0 {
			headerSuffix += fmt.Sprintf(", %d new", p.NewCount)
		}
		headerSuffix += ")"
		fmt.Fprintf(w, "%s %s\n", c.bold("=== "+p.Name+" ==="), c.yellow(headerSuffix))

		for _, em := range p.Emails {
			if len(em.Findings) == 0 {
				continue
			}
			fmt.Fprintf(w, "  %s\n", c.cyan(em.Email))
			for _, item := range em.Findings {
				renderFinding(w, item, opts, c)
			}
		}
	}

	if len(cleanPeople) > 0 {
		fmt.Fprintf(w, "\n%s %s\n", c.dim("No findings for:"), strings.Join(cleanPeople, ", "))
	}

	renderErrors(w, rep.CheckErrors, c)

	fmt.Fprintln(w)
	summary := fmt.Sprintf("Summary: %d finding(s) across %d of %d person(s)", rep.TotalFindings, rep.PeopleWithFindings, rep.TotalPeople)
	if rep.TotalNew > 0 {
		summary += fmt.Sprintf(" (%d new in this check)", rep.TotalNew)
	}
	fmt.Fprintln(w, c.bold(summary+"."))
	fmt.Fprintln(w, c.dim("Acknowledge items with: hibp ack <id> [id...]  (or run 'hibp ack' interactively)"))
	return nil
}

func renderErrors(w io.Writer, errs []EmailCheckError, c styler) {
	if len(errs) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, c.red("Errors during check:"))
	for _, e := range errs {
		fmt.Fprintf(w, "  - %s: %s\n", e.Email, e.Error)
	}
}

func renderFinding(w io.Writer, item FindingItem, opts RenderOptions, c styler) {
	f := item.Finding

	kindLabel := kindBadge(f.Kind, c)
	var tags []string
	if item.IsNew {
		tags = append(tags, c.red("[NEW]"))
	}
	if f.IsAcknowledged() {
		tags = append(tags, c.green("[ACK "+f.AcknowledgedAt.Format("2006-01-02")+"]"))
	}
	if f.Kind == store.KindBreach && f.Breach != nil {
		for _, t := range BreachTags(f.Breach) {
			tags = append(tags, c.yellow("["+t+"]"))
		}
	}
	tagStr := ""
	if len(tags) > 0 {
		tagStr = " " + strings.Join(tags, " ")
	}

	dateStr := findingDisplayDate(f)
	if dateStr != "" {
		dateStr = " (" + dateStr + ")"
	}

	if opts.Compact {
		fmt.Fprintf(w, "    [%s] %-11s %s%s%s\n", c.dim(f.ID), kindLabel, f.DisplayName(), dateStr, tagStr)
		return
	}

	fmt.Fprintf(w, "    [%s] %s  %s%s%s\n", c.dim(f.ID), kindLabel, c.bold(f.DisplayName()), dateStr, tagStr)

	switch f.Kind {
	case store.KindBreach:
		if b := f.Breach; b != nil {
			if len(b.DataClasses) > 0 {
				fmt.Fprintf(w, "               Data: %s\n", strings.Join(b.DataClasses, ", "))
			}
			var metaParts []string
			if b.Domain != "" {
				metaParts = append(metaParts, "Domain: "+b.Domain)
			}
			if b.PwnCount > 0 {
				metaParts = append(metaParts, "Accounts: "+FormatIntWithCommas(b.PwnCount))
			}
			if len(metaParts) > 0 {
				fmt.Fprintf(w, "               %s\n", c.dim(strings.Join(metaParts, " | ")))
			}
			if opts.Details && b.Description != "" {
				desc := StripHTML(b.Description)
				for _, line := range WrapText(desc, 84) {
					fmt.Fprintf(w, "               %s\n", line)
				}
			}
		}
	case store.KindPaste:
		if p := f.Paste; p != nil {
			var metaParts []string
			if p.Title != "" {
				metaParts = append(metaParts, "Title: "+p.Title)
			}
			if p.EmailCount > 0 {
				metaParts = append(metaParts, fmt.Sprintf("Emails in paste: %s", FormatIntWithCommas(int64(p.EmailCount))))
			}
			if len(metaParts) > 0 {
				fmt.Fprintf(w, "               %s\n", c.dim(strings.Join(metaParts, " | ")))
			}
		}
	case store.KindStealerLog:
		if s := f.StealerLog; s != nil {
			fmt.Fprintf(w, "               %s\n", c.dim("Email found in infostealer log for website domain "+s.Domain))
		}
	}

	if f.AckNote != "" {
		fmt.Fprintf(w, "               %s %s\n", c.dim("Note:"), f.AckNote)
	}
}

func BreachTags(b *store.BreachDetails) []string {
	if b == nil {
		return nil
	}
	var tags []string
	if !b.IsVerified {
		tags = append(tags, "UNVERIFIED")
	}
	if b.IsSpamList {
		tags = append(tags, "SPAM LIST")
	}
	if b.IsRetired {
		tags = append(tags, "RETIRED")
	}
	if b.IsSensitive {
		tags = append(tags, "SENSITIVE")
	}
	if b.IsFabricated {
		tags = append(tags, "FABRICATED")
	}
	if b.IsMalware {
		tags = append(tags, "MALWARE")
	}
	if b.IsStealerLog {
		tags = append(tags, "STEALER LOG")
	}
	return tags
}

func kindRank(k store.FindingKind) int {
	switch k {
	case store.KindBreach:
		return 0
	case store.KindPaste:
		return 1
	case store.KindStealerLog:
		return 2
	default:
		return 3
	}
}

func kindBadge(k store.FindingKind, c styler) string {
	switch k {
	case store.KindBreach:
		return c.red("BREACH     ")
	case store.KindPaste:
		return c.yellow("PASTE      ")
	case store.KindStealerLog:
		return c.magenta("STEALER LOG")
	default:
		return string(k)
	}
}

func findingSortDate(f store.Finding) string {
	switch f.Kind {
	case store.KindBreach:
		if f.Breach != nil {
			if f.Breach.BreachDate != "" {
				return f.Breach.BreachDate
			}
			return f.Breach.AddedDate
		}
	case store.KindPaste:
		if f.Paste != nil {
			return f.Paste.Date
		}
	}
	return f.FirstSeenAt.Format("2006-01-02")
}

func findingDisplayDate(f store.Finding) string {
	switch f.Kind {
	case store.KindBreach:
		if f.Breach != nil && f.Breach.BreachDate != "" {
			return f.Breach.BreachDate
		}
	case store.KindPaste:
		if f.Paste != nil && f.Paste.Date != "" {
			if len(f.Paste.Date) >= 10 {
				return f.Paste.Date[:10]
			}
			return f.Paste.Date
		}
	case store.KindStealerLog:
		return "first seen " + f.FirstSeenAt.Format("2006-01-02")
	}
	return ""
}

var (
	reBreakTag = regexp.MustCompile(`(?i)<(br\s*/?|/p)>`)
	reHTMLTag  = regexp.MustCompile(`<[^>]+>`)
	reSpaces   = regexp.MustCompile(`\s+`)
)

func StripHTML(s string) string {
	s = reBreakTag.ReplaceAllString(s, " ")
	s = reHTMLTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = reSpaces.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func WrapText(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := words[0]
	for _, word := range words[1:] {
		if len(cur)+1+len(word) > width {
			lines = append(lines, cur)
			cur = word
		} else {
			cur += " " + word
		}
	}
	lines = append(lines, cur)
	return lines
}

func FormatIntWithCommas(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

type styler struct {
	enabled bool
}

func newStyler(enabled bool) styler {
	return styler{enabled: enabled}
}

func (s styler) wrap(code, text string) string {
	if !s.enabled {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(t string) string    { return s.wrap("1", t) }
func (s styler) dim(t string) string     { return s.wrap("2", t) }
func (s styler) red(t string) string     { return s.wrap("31", t) }
func (s styler) green(t string) string   { return s.wrap("32", t) }
func (s styler) yellow(t string) string  { return s.wrap("33", t) }
func (s styler) magenta(t string) string { return s.wrap("35", t) }
func (s styler) cyan(t string) string    { return s.wrap("36", t) }
