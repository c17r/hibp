package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hibp/internal/hibp"
	"hibp/internal/report"
	"hibp/internal/store"
)

func (a *App) cmdCheck(ctx context.Context, global GlobalOpts, args []string) int {
	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}

	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	personFilter := fs.String("person", "", "only check and report emails for this person")
	emailFilter := fs.String("email", "", "only check and report this email address")
	format := fs.String("format", "text", "output format: text or json")
	details := fs.Bool("details", false, "include full breach descriptions")
	compact := fs.Bool("compact", false, "one line per finding")
	var quiet bool
	fs.BoolVar(&quiet, "quiet", false, "suppress output unless there are unacknowledged findings")
	fs.BoolVar(&quiet, "q", false, "suppress output unless there are unacknowledged findings")
	failOnFindings := fs.Bool("fail-on-findings", false, "exit with code 2 if unacknowledged findings exist")
	verbose := fs.Bool("verbose", false, "print progress details to stderr")
	excludeUnverified := fs.Bool("exclude-unverified", cfg.ExcludeUnverified, "exclude unverified breaches")
	excludeSpam := fs.Bool("exclude-spam", cfg.ExcludeSpam, "exclude spam lists")
	excludeRetired := fs.Bool("exclude-retired", cfg.ExcludeRetired, "exclude retired breaches")
	excludePastes := fs.Bool("exclude-pastes", cfg.ExcludePastes, "exclude pastes")
	excludeStealerLogs := fs.Bool("exclude-stealer-logs", cfg.ExcludeStealerLogs, "exclude stealer logs")

	pos, err := parseFlagsPermissive(fs, args)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}
	if len(pos) > 0 {
		fmt.Fprintf(a.Err, "Unexpected argument(s): %s\n", strings.Join(pos, " "))
		return ExitError
	}
	if err := validateFormat(*format); err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}

	apiKey, _ := cfg.ResolveAPIKey(global.APIKey)
	if apiKey == "" {
		fmt.Fprintln(a.Err, "Error: HIBP API key is not configured.")
		fmt.Fprintln(a.Err, "Set HIBP_API_KEY in your environment, pass --api-key, or run:")
		fmt.Fprintln(a.Err, "  hibp config set api-key <YOUR_API_KEY>")
		return ExitError
	}

	dataPath, _ := cfg.ResolveDataFile(global.DataFile)
	data, err := store.Load(dataPath)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading data: %v\n", err)
		return ExitError
	}

	emailsToCheck, err := selectEmailsToCheck(data, *personFilter, *emailFilter)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}
	if len(emailsToCheck) == 0 {
		if !quiet {
			fmt.Fprintln(a.Out, "No tracked email addresses to check. Add someone with: hibp person add \"Alice\" alice@example.com")
		}
		return ExitOK
	}

	showProgress := !quiet && (*verbose || (a.IsStderrTTY != nil && a.IsStderrTTY() && !strings.EqualFold(*format, "json")))
	onRateWait := func(wait time.Duration, attempt int) {
		if showProgress {
			fmt.Fprintf(a.Err, "  Rate limited by HIBP (attempt %d), waiting %s...\n", attempt, wait.Round(time.Second))
		}
	}

	client := a.NewHIBPClient(apiKey, cfg.ResolveAPIBaseURL(), onRateWait)

	// Query subscription status to calibrate RPM and check stealer log availability.
	checkStealerLogs := !*excludeStealerLogs
	subSummary := ""
	sub, subErr := client.SubscriptionStatus(ctx)
	if subErr != nil {
		var apiErr *hibp.APIError
		if errors.As(subErr, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
			fmt.Fprintf(a.Err, "Error: HIBP rejected the API key (%v)\n", apiErr)
			return ExitError
		}
		if errors.Is(subErr, context.Canceled) {
			fmt.Fprintln(a.Err, "Cancelled.")
			return ExitError
		}
		if showProgress {
			fmt.Fprintf(a.Err, "Note: could not read subscription status (%v); using default rate limit.\n", subErr)
		}
	} else if sub != nil {
		if sub.Rpm > 0 {
			client.SetRPM(sub.Rpm)
		}
		if !sub.IncludesStealerLogs {
			checkStealerLogs = false
		}
		subSummary = fmt.Sprintf(" (Subscription: %s, %d RPM)", sub.SubscriptionName, sub.Rpm)
	}

	if showProgress {
		fmt.Fprintf(a.Err, "Checking %d email(s)...%s\n", len(emailsToCheck), subSummary)
	}

	newIDs := make(map[string]bool)
	var checkErrors []report.EmailCheckError
	checkedAny := false

	for i, email := range emailsToCheck {
		if ctx.Err() != nil {
			break
		}
		if showProgress {
			fmt.Fprintf(a.Err, "  [%d/%d] %s\n", i+1, len(emailsToCheck), email)
		}

		now := a.Now()
		var emailErrs []string
		stealerNote := ""

		// 1. Breaches (all: verified, unverified, spam lists, retired, sensitive, malware, stealer log breaches)
		breaches, err := client.BreachesForAccount(ctx, email)
		if err != nil {
			var apiErr *hibp.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
				fmt.Fprintf(a.Err, "Error: HIBP rejected the API key (%v)\n", apiErr)
				if checkedAny {
					_ = data.Save(dataPath)
				}
				return ExitError
			}
			if errors.Is(err, context.Canceled) {
				break
			}
			emailErrs = append(emailErrs, fmt.Sprintf("breaches: %v", err))
		} else {
			for _, b := range breaches {
				f := store.Finding{
					Email:      email,
					Kind:       store.KindBreach,
					ExternalID: b.Name,
					Breach: &store.BreachDetails{
						Name:               b.Name,
						Title:              b.Title,
						Domain:             b.Domain,
						BreachDate:         b.BreachDate,
						AddedDate:          b.AddedDate,
						ModifiedDate:       b.ModifiedDate,
						PwnCount:           b.PwnCount,
						Description:        b.Description,
						DataClasses:        b.DataClasses,
						IsVerified:         b.IsVerified,
						IsFabricated:       b.IsFabricated,
						IsSensitive:        b.IsSensitive,
						IsRetired:          b.IsRetired,
						IsSpamList:         b.IsSpamList,
						IsMalware:          b.IsMalware,
						IsStealerLog:       b.IsStealerLog,
						IsSubscriptionFree: b.IsSubscriptionFree,
					},
				}
				if isNew, id := data.UpsertFinding(f, now); isNew {
					newIDs[id] = true
				}
			}
		}

		// 2. Pastes
		if !*excludePastes && ctx.Err() == nil {
			pastes, err := client.PastesForAccount(ctx, email)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					break
				}
				emailErrs = append(emailErrs, fmt.Sprintf("pastes: %v", err))
			} else {
				for _, p := range pastes {
					extID := p.Source + ":" + p.ID
					f := store.Finding{
						Email:      email,
						Kind:       store.KindPaste,
						ExternalID: extID,
						Paste: &store.PasteDetails{
							Source:     p.Source,
							ID:         p.ID,
							Title:      p.Title,
							Date:       p.Date,
							EmailCount: p.EmailCount,
						},
					}
					if isNew, id := data.UpsertFinding(f, now); isNew {
						newIDs[id] = true
					}
				}
			}
		}

		// 3. Stealer logs (Pro tier / verified domains)
		if checkStealerLogs && ctx.Err() == nil {
			domains, err := client.StealerLogsForEmail(ctx, email)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					break
				}
				if errors.Is(err, hibp.ErrStealerLogsUnavailable) {
					stealerNote = "stealer logs require a Pro subscription and verified email domain"
					if *verbose && !quiet {
						fmt.Fprintf(a.Err, "    Note: %s (%s)\n", email, stealerNote)
					}
				} else {
					emailErrs = append(emailErrs, fmt.Sprintf("stealer logs: %v", err))
				}
			} else {
				for _, dom := range domains {
					f := store.Finding{
						Email:      email,
						Kind:       store.KindStealerLog,
						ExternalID: dom,
						StealerLog: &store.StealerLogDetails{
							Domain: dom,
						},
					}
					if isNew, id := data.UpsertFinding(f, now); isNew {
						newIDs[id] = true
					}
				}
			}
		}

		errMsg := strings.Join(emailErrs, "; ")
		data.SetEmailChecked(email, now, errMsg, stealerNote)
		if errMsg != "" {
			checkErrors = append(checkErrors, report.EmailCheckError{Email: email, Error: errMsg})
		}
		checkedAny = true
	}

	if checkedAny {
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data file %s: %v\n", dataPath, err)
			return ExitError
		}
	}

	if ctx.Err() != nil {
		fmt.Fprintln(a.Err, "Check interrupted (partial progress saved).")
		return ExitError
	}

	if showProgress {
		fmt.Fprintln(a.Err)
	}

	rep := report.Build(data, report.Filter{
		Person:             *personFilter,
		Email:              *emailFilter,
		ExcludeUnverified:  *excludeUnverified,
		ExcludeSpam:        *excludeSpam,
		ExcludeRetired:     *excludeRetired,
		ExcludePastes:      *excludePastes,
		ExcludeStealerLogs: *excludeStealerLogs,
	}, newIDs, checkErrors, a.Now())

	if err := report.Render(a.Out, rep, report.RenderOptions{
		Format:  *format,
		Color:   a.useColor(global.NoColor),
		Details: *details,
		Compact: *compact,
		Quiet:   quiet,
	}); err != nil {
		fmt.Fprintf(a.Err, "Error rendering report: %v\n", err)
		return ExitError
	}

	if len(checkErrors) > 0 {
		return ExitError
	}
	if *failOnFindings && rep.TotalFindings > 0 {
		return ExitFindings
	}
	return ExitOK
}

func (a *App) cmdReport(global GlobalOpts, args []string) int {
	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}

	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	personFilter := fs.String("person", "", "filter report to this person")
	emailFilter := fs.String("email", "", "filter report to this email address")
	includeAll := fs.Bool("all", false, "include acknowledged findings")
	onlyAcked := fs.Bool("acknowledged", false, "show only acknowledged findings")
	format := fs.String("format", "text", "output format: text or json")
	details := fs.Bool("details", false, "include full breach descriptions")
	compact := fs.Bool("compact", false, "one line per finding")
	var quiet bool
	fs.BoolVar(&quiet, "quiet", false, "suppress output unless there are matching findings")
	fs.BoolVar(&quiet, "q", false, "suppress output unless there are matching findings")
	failOnFindings := fs.Bool("fail-on-findings", false, "exit with code 2 if matching findings exist")
	excludeUnverified := fs.Bool("exclude-unverified", cfg.ExcludeUnverified, "exclude unverified breaches")
	excludeSpam := fs.Bool("exclude-spam", cfg.ExcludeSpam, "exclude spam lists")
	excludeRetired := fs.Bool("exclude-retired", cfg.ExcludeRetired, "exclude retired breaches")
	excludePastes := fs.Bool("exclude-pastes", cfg.ExcludePastes, "exclude pastes")
	excludeStealerLogs := fs.Bool("exclude-stealer-logs", cfg.ExcludeStealerLogs, "exclude stealer logs")

	pos, err := parseFlagsPermissive(fs, args)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}
	if len(pos) > 0 {
		fmt.Fprintf(a.Err, "Unexpected argument(s): %s\n", strings.Join(pos, " "))
		return ExitError
	}
	if err := validateFormat(*format); err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}

	dataPath, _ := cfg.ResolveDataFile(global.DataFile)
	data, err := store.Load(dataPath)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading data: %v\n", err)
		return ExitError
	}

	if *personFilter != "" {
		if _, idx := data.FindPerson(*personFilter); idx < 0 {
			fmt.Fprintf(a.Err, "Error: person %q not found\n", *personFilter)
			return ExitError
		}
	}

	rep := report.Build(data, report.Filter{
		Person:              *personFilter,
		Email:               *emailFilter,
		IncludeAcknowledged: *includeAll,
		OnlyAcknowledged:    *onlyAcked,
		ExcludeUnverified:   *excludeUnverified,
		ExcludeSpam:         *excludeSpam,
		ExcludeRetired:      *excludeRetired,
		ExcludePastes:       *excludePastes,
		ExcludeStealerLogs:  *excludeStealerLogs,
	}, nil, nil, a.Now())

	if err := report.Render(a.Out, rep, report.RenderOptions{
		Format:  *format,
		Color:   a.useColor(global.NoColor),
		Details: *details,
		Compact: *compact,
		Quiet:   quiet,
	}); err != nil {
		fmt.Fprintf(a.Err, "Error rendering report: %v\n", err)
		return ExitError
	}

	if *failOnFindings && rep.TotalFindings > 0 {
		return ExitFindings
	}
	return ExitOK
}

func selectEmailsToCheck(data *store.Data, personFilter, emailFilter string) ([]string, error) {
	emailFilter = store.NormalizeEmail(emailFilter)

	if strings.TrimSpace(personFilter) != "" {
		p, idx := data.FindPerson(personFilter)
		if idx < 0 {
			return nil, fmt.Errorf("person %q not found", personFilter)
		}
		if emailFilter == "" {
			out := make([]string, len(p.Emails))
			copy(out, p.Emails)
			return out, nil
		}
		for _, em := range p.Emails {
			if em == emailFilter {
				return []string{em}, nil
			}
		}
		return nil, fmt.Errorf("email %q is not associated with %q", emailFilter, p.Name)
	}

	if emailFilter != "" {
		for _, em := range data.AllTrackedEmails() {
			if em == emailFilter {
				return []string{em}, nil
			}
		}
		return nil, fmt.Errorf("email %q is not tracked under any person", emailFilter)
	}

	return data.AllTrackedEmails(), nil
}

func validateFormat(format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "json":
		return nil
	default:
		return fmt.Errorf("unsupported format %q (expected text or json)", format)
	}
}
