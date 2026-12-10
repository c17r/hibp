package cli

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"strings"

	"hibp/internal/report"
	"hibp/internal/store"
)

func (a *App) cmdAck(global GlobalOpts, args []string) int {
	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}

	fs := flag.NewFlagSet("ack", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	note := fs.String("note", "", "optional note to attach to acknowledgment")
	personFilter := fs.String("person", "", "acknowledge all unacknowledged items for this person")
	emailFilter := fs.String("email", "", "acknowledge all unacknowledged items for this email")
	kindFilter := fs.String("kind", "", "restrict filter to: breach, paste, or stealer_log")
	allFlag := fs.Bool("all", false, "acknowledge all unacknowledged items")
	interactive := fs.Bool("interactive", false, "interactively review and acknowledge items")
	interactiveShort := fs.Bool("i", false, "interactively review and acknowledge items")
	showDetails := fs.Bool("details", false, "show full breach descriptions automatically in interactive mode")

	ids, err := parseFlagsPermissive(fs, args)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}

	dataPath, _ := cfg.ResolveDataFile(global.DataFile)
	data, err := store.Load(dataPath)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading data: %v\n", err)
		return ExitError
	}

	hasBulkFilter := *allFlag || *personFilter != "" || *emailFilter != "" || *kindFilter != ""
	wantInteractive := *interactive || *interactiveShort || (len(ids) == 0 && !hasBulkFilter)

	if wantInteractive {
		if len(ids) > 0 {
			fmt.Fprintln(a.Err, "Error: cannot combine explicit finding IDs with interactive mode.")
			return ExitError
		}
		return a.runInteractiveAck(data, dataPath, *personFilter, *emailFilter, *kindFilter, *showDetails)
	}

	if len(ids) > 0 && hasBulkFilter {
		fmt.Fprintln(a.Err, "Error: specify either finding IDs or filter flags (--all/--person/--email/--kind), not both.")
		return ExitError
	}

	now := a.Now()
	changedCount := 0

	if len(ids) > 0 {
		for _, id := range ids {
			f, changed, err := data.Acknowledge(id, *note, now)
			if err != nil {
				fmt.Fprintf(a.Err, "Error: %v\n", err)
				return ExitError
			}
			if changed {
				changedCount++
				fmt.Fprintf(a.Out, "Acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
			} else {
				fmt.Fprintf(a.Out, "Already acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
			}
		}
	} else {
		// Bulk acknowledgment via filters.
		if *personFilter != "" {
			if _, idx := data.FindPerson(*personFilter); idx < 0 {
				fmt.Fprintf(a.Err, "Error: person %q not found\n", *personFilter)
				return ExitError
			}
		}
		normKind, err := parseKindFilter(*kindFilter)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		targets := collectMatchingUnacked(data, *personFilter, *emailFilter, normKind)
		if len(targets) == 0 {
			fmt.Fprintln(a.Out, "No matching unacknowledged findings.")
			return ExitOK
		}
		for _, id := range targets {
			f, changed, err := data.Acknowledge(id, *note, now)
			if err != nil {
				fmt.Fprintf(a.Err, "Error: %v\n", err)
				return ExitError
			}
			if changed {
				changedCount++
				fmt.Fprintf(a.Out, "Acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
			}
		}
	}

	if changedCount > 0 || *note != "" {
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
	}
	fmt.Fprintf(a.Out, "Done (%d newly acknowledged).\n", changedCount)
	return ExitOK
}

func (a *App) runInteractiveAck(data *store.Data, dataPath, personFilter, emailFilter, kindFilter string, showDetails bool) int {
	if personFilter != "" {
		if _, idx := data.FindPerson(personFilter); idx < 0 {
			fmt.Fprintf(a.Err, "Error: person %q not found\n", personFilter)
			return ExitError
		}
	}
	normKind, err := parseKindFilter(kindFilter)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}

	rep := report.Build(data, report.Filter{
		Person: personFilter,
		Email:  emailFilter,
	}, nil, nil, a.Now())

	type reviewEntry struct {
		personName string
		finding    store.Finding
	}
	var entries []reviewEntry
	seen := make(map[string]struct{})
	for _, p := range rep.People {
		for _, em := range p.Emails {
			for _, item := range em.Findings {
				if normKind != "" && item.Finding.Kind != normKind {
					continue
				}
				if _, dup := seen[item.Finding.ID]; dup {
					continue
				}
				seen[item.Finding.ID] = struct{}{}
				entries = append(entries, reviewEntry{
					personName: p.Name,
					finding:    item.Finding,
				})
			}
		}
	}

	if len(entries) == 0 {
		fmt.Fprintln(a.Out, "No unacknowledged findings to review.")
		return ExitOK
	}

	reader := bufio.NewReader(a.In)
	acked := 0
	ackAllRemaining := false

	for i, entry := range entries {
		f := entry.finding
		if ackAllRemaining {
			if _, changed, err := data.Acknowledge(f.ID, "", a.Now()); err == nil && changed {
				acked++
				fmt.Fprintf(a.Out, "Acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
			}
			continue
		}

		fmt.Fprintf(a.Out, "\n[%d/%d] %s — %s\n", i+1, len(entries), entry.personName, f.Email)
		fmt.Fprintf(a.Out, "  ID:   %s (%s)\n", f.ID, f.Kind)
		fmt.Fprintf(a.Out, "  Item: %s\n", f.DisplayName())
		if f.Kind == store.KindBreach && f.Breach != nil {
			if f.Breach.BreachDate != "" {
				fmt.Fprintf(a.Out, "  Date: %s\n", f.Breach.BreachDate)
			}
			if len(f.Breach.DataClasses) > 0 {
				fmt.Fprintf(a.Out, "  Data: %s\n", strings.Join(f.Breach.DataClasses, ", "))
			}
			if tags := report.BreachTags(f.Breach); len(tags) > 0 {
				fmt.Fprintf(a.Out, "  Tags: %s\n", strings.Join(tags, ", "))
			}
		}

		if showDetails {
			a.printFindingDetails(f)
		}

		for {
			fmt.Fprint(a.Out, "Acknowledge? [y]es / [n]o / [d]etails / [c]omment+yes / [a]ll remaining / [q]uit (default: n): ")
			line, readErr := reader.ReadString('\n')
			if readErr != nil && len(line) == 0 {
				goto done
			}
			choice := strings.ToLower(strings.TrimSpace(line))
			switch choice {
			case "d", "detail", "details", "desc", "description", "info":
				a.printFindingDetails(f)
				continue
			case "y", "yes":
				if _, changed, err := data.Acknowledge(f.ID, "", a.Now()); err == nil && changed {
					acked++
					fmt.Fprintln(a.Out, "  -> Acknowledged.")
				}
			case "c", "comment":
				fmt.Fprint(a.Out, "  Note: ")
				noteLine, _ := reader.ReadString('\n')
				if _, changed, err := data.Acknowledge(f.ID, strings.TrimSpace(noteLine), a.Now()); err == nil && changed {
					acked++
					fmt.Fprintln(a.Out, "  -> Acknowledged with note.")
				}
			case "a", "all":
				ackAllRemaining = true
				if _, changed, err := data.Acknowledge(f.ID, "", a.Now()); err == nil && changed {
					acked++
					fmt.Fprintf(a.Out, "Acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
				}
			case "q", "quit":
				goto done
			default:
				fmt.Fprintln(a.Out, "  -> Skipped.")
			}
			break
		}
	}

done:
	if acked > 0 {
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
	}
	fmt.Fprintf(a.Out, "\nAcknowledged %d item(s).\n", acked)
	return ExitOK
}

func (a *App) printFindingDetails(f store.Finding) {
	switch f.Kind {
	case store.KindBreach:
		if b := f.Breach; b != nil {
			if b.Domain != "" {
				fmt.Fprintf(a.Out, "  Domain:   %s\n", b.Domain)
			}
			if b.PwnCount > 0 {
				fmt.Fprintf(a.Out, "  Accounts: %s\n", report.FormatIntWithCommas(b.PwnCount))
			}
			if b.AddedDate != "" {
				fmt.Fprintf(a.Out, "  Added:    %s\n", b.AddedDate)
			}
			if b.ModifiedDate != "" && b.ModifiedDate != b.AddedDate {
				fmt.Fprintf(a.Out, "  Modified: %s\n", b.ModifiedDate)
			}
			desc := report.StripHTML(b.Description)
			if desc != "" {
				fmt.Fprintln(a.Out, "  Description:")
				for _, line := range report.WrapText(desc, 78) {
					fmt.Fprintf(a.Out, "    %s\n", line)
				}
			} else {
				fmt.Fprintln(a.Out, "  Description: (none provided by HIBP)")
			}
		}
	case store.KindPaste:
		if p := f.Paste; p != nil {
			fmt.Fprintf(a.Out, "  Source:   %s (ID: %s)\n", p.Source, p.ID)
			if p.Title != "" {
				fmt.Fprintf(a.Out, "  Title:    %s\n", p.Title)
			}
			if p.Date != "" {
				fmt.Fprintf(a.Out, "  Date:     %s\n", p.Date)
			}
			if p.EmailCount > 0 {
				fmt.Fprintf(a.Out, "  Emails:   %s\n", report.FormatIntWithCommas(int64(p.EmailCount)))
			}
		}
	case store.KindStealerLog:
		if s := f.StealerLog; s != nil {
			fmt.Fprintf(a.Out, "  Details:  Email appeared in infostealer log for website domain %s\n", s.Domain)
			fmt.Fprintf(a.Out, "  First seen: %s | Last seen: %s\n",
				f.FirstSeenAt.Local().Format("2006-01-02 15:04"),
				f.LastSeenAt.Local().Format("2006-01-02 15:04"),
			)
		}
	}
	if f.AckNote != "" {
		fmt.Fprintf(a.Out, "  Note:     %s\n", f.AckNote)
	}
}

func (a *App) cmdUnack(global GlobalOpts, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(a.Err, "Usage: hibp unack <id...>")
		return ExitError
	}

	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}
	dataPath, _ := cfg.ResolveDataFile(global.DataFile)
	data, err := store.Load(dataPath)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading data: %v\n", err)
		return ExitError
	}

	changedCount := 0
	for _, id := range args {
		f, changed, err := data.Unacknowledge(id)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if changed {
			changedCount++
			fmt.Fprintf(a.Out, "Unacknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
		} else {
			fmt.Fprintf(a.Out, "Not currently acknowledged [%s] %s (%s)\n", f.ID, f.DisplayName(), f.Email)
		}
	}

	if changedCount > 0 {
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
	}
	return ExitOK
}

func parseKindFilter(raw string) (store.FindingKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "breach", "breaches":
		return store.KindBreach, nil
	case "paste", "pastes":
		return store.KindPaste, nil
	case "stealer_log", "stealer-log", "stealer", "stealer_logs", "stealer-logs":
		return store.KindStealerLog, nil
	default:
		return "", fmt.Errorf("unknown kind %q (valid: breach, paste, stealer_log)", raw)
	}
}

func collectMatchingUnacked(data *store.Data, personFilter, emailFilter string, kind store.FindingKind) []string {
	var allowedEmails map[string]struct{}
	if personFilter != "" {
		allowedEmails = make(map[string]struct{})
		if p, idx := data.FindPerson(personFilter); idx >= 0 {
			for _, em := range p.Emails {
				allowedEmails[em] = struct{}{}
			}
		}
	}
	normEmail := store.NormalizeEmail(emailFilter)

	var ids []string
	for _, f := range data.Findings {
		if f.IsAcknowledged() {
			continue
		}
		if allowedEmails != nil {
			if _, ok := allowedEmails[f.Email]; !ok {
				continue
			}
		}
		if normEmail != "" && f.Email != normEmail {
			continue
		}
		if kind != "" && f.Kind != kind {
			continue
		}
		ids = append(ids, f.ID)
	}
	return ids
}
