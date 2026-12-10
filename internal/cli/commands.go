package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"hibp/internal/config"
	"hibp/internal/store"
)

func (a *App) cmdPerson(global GlobalOpts, args []string) int {
	if len(args) == 0 {
		a.printCommandHelp("person")
		return ExitOK
	}
	sub := strings.ToLower(args[0])
	subArgs := args[1:]

	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}
	dataPath, _ := cfg.ResolveDataFile(global.DataFile)

	switch sub {
	case "add":
		if len(subArgs) < 1 {
			fmt.Fprintln(a.Err, "Usage: hibp person add <name> [email...]")
			return ExitError
		}
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		name := subArgs[0]
		emails := subArgs[1:]
		if err := data.AddPerson(name, emails...); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
		if len(emails) > 0 {
			fmt.Fprintf(a.Out, "Added person %q with %d email(s).\n", name, len(emails))
		} else {
			fmt.Fprintf(a.Out, "Added person %q.\n", name)
		}
		return ExitOK

	case "remove", "rm", "delete":
		fs := flag.NewFlagSet("person remove", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		purge := fs.Bool("purge", false, "also remove orphaned findings")
		pos, err := parseFlagsPermissive(fs, subArgs)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if len(pos) != 1 {
			fmt.Fprintln(a.Err, "Usage: hibp person remove <name> [--purge]")
			return ExitError
		}
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.RemovePerson(pos[0], *purge); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Removed person %q.\n", pos[0])
		return ExitOK

	case "rename":
		if len(subArgs) != 2 {
			fmt.Fprintln(a.Err, "Usage: hibp person rename <old-name> <new-name>")
			return ExitError
		}
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.RenamePerson(subArgs[0], subArgs[1]); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Renamed %q to %q.\n", subArgs[0], subArgs[1])
		return ExitOK

	case "list", "ls":
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if len(data.People) == 0 {
			fmt.Fprintln(a.Out, "No people tracked yet.")
			return ExitOK
		}
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "PERSON\tEMAILS")
		for _, p := range data.People {
			emails := "(none)"
			if len(p.Emails) > 0 {
				emails = strings.Join(p.Emails, ", ")
			}
			fmt.Fprintf(tw, "%s\t%s\n", p.Name, emails)
		}
		_ = tw.Flush()
		return ExitOK

	default:
		fmt.Fprintf(a.Err, "Unknown person subcommand %q.\n", sub)
		a.printCommandHelp("person")
		return ExitError
	}
}

func (a *App) cmdEmail(global GlobalOpts, args []string) int {
	if len(args) == 0 {
		a.printCommandHelp("email")
		return ExitOK
	}
	sub := strings.ToLower(args[0])
	subArgs := args[1:]

	cfg, _, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}
	dataPath, _ := cfg.ResolveDataFile(global.DataFile)

	switch sub {
	case "add":
		if len(subArgs) < 2 {
			fmt.Fprintln(a.Err, "Usage: hibp email add <person> <email...>")
			return ExitError
		}
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		added, err := data.AddEmails(subArgs[0], subArgs[1:]...)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
		if len(added) == 0 {
			fmt.Fprintf(a.Out, "All specified email(s) are already tracked for %q.\n", subArgs[0])
		} else {
			fmt.Fprintf(a.Out, "Added %d email(s) to %q: %s\n", len(added), subArgs[0], strings.Join(added, ", "))
		}
		return ExitOK

	case "remove", "rm", "delete":
		fs := flag.NewFlagSet("email remove", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		purge := fs.Bool("purge", false, "also remove orphaned findings")
		pos, err := parseFlagsPermissive(fs, subArgs)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if len(pos) < 2 {
			fmt.Fprintln(a.Err, "Usage: hibp email remove <person> <email...> [--purge]")
			return ExitError
		}
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		removed, err := data.RemoveEmails(pos[0], *purge, pos[1:]...)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := data.Save(dataPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving data: %v\n", err)
			return ExitError
		}
		if len(removed) == 0 {
			fmt.Fprintf(a.Out, "None of those email(s) were found for %q.\n", pos[0])
		} else {
			fmt.Fprintf(a.Out, "Removed %d email(s) from %q: %s\n", len(removed), pos[0], strings.Join(removed, ", "))
		}
		return ExitOK

	case "list", "ls":
		data, err := store.Load(dataPath)
		if err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		var filterPerson string
		if len(subArgs) > 0 {
			filterPerson = subArgs[0]
			if _, idx := data.FindPerson(filterPerson); idx < 0 {
				fmt.Fprintf(a.Err, "Error: person %q not found\n", filterPerson)
				return ExitError
			}
		}
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "PERSON\tEMAIL\tLAST CHECKED")
		rows := 0
		for _, p := range data.People {
			if filterPerson != "" && !strings.EqualFold(p.Name, filterPerson) {
				continue
			}
			for _, em := range p.Emails {
				lastChecked := "never"
				if meta := data.Emails[em]; meta != nil && meta.LastCheckedAt != nil {
					lastChecked = meta.LastCheckedAt.Local().Format("2006-01-02 15:04")
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", p.Name, em, lastChecked)
				rows++
			}
		}
		if rows == 0 {
			fmt.Fprintln(a.Out, "No email addresses tracked.")
			return ExitOK
		}
		_ = tw.Flush()
		return ExitOK

	default:
		fmt.Fprintf(a.Err, "Unknown email subcommand %q.\n", sub)
		a.printCommandHelp("email")
		return ExitError
	}
}

func (a *App) cmdConfig(global GlobalOpts, args []string) int {
	if len(args) == 0 {
		a.printCommandHelp("config")
		return ExitOK
	}
	sub := strings.ToLower(args[0])
	subArgs := args[1:]

	cfg, cfgPath, err := a.loadConfig(global)
	if err != nil {
		fmt.Fprintf(a.Err, "Error loading config: %v\n", err)
		return ExitError
	}

	switch sub {
	case "show":
		fs := flag.NewFlagSet("config show", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		reveal := fs.Bool("reveal", false, "show unmasked API key")
		if _, err := parseFlagsPermissive(fs, subArgs); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		apiKey, keySrc := cfg.ResolveAPIKey(global.APIKey)
		dataPath, dataSrc := cfg.ResolveDataFile(global.DataFile)

		displayedKey := config.MaskSecret(apiKey)
		if *reveal && apiKey != "" {
			displayedKey = apiKey
		}

		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "Config file:\t%s\n", cfgPath)
		fmt.Fprintf(tw, "Data file:\t%s\t(%s)\n", dataPath, dataSrc)
		fmt.Fprintf(tw, "API key:\t%s\t(%s)\n", displayedKey, keySrc)
		fmt.Fprintf(tw, "API base URL:\t%s\n", cfg.ResolveAPIBaseURL())
		fmt.Fprintf(tw, "Exclude unverified:\t%v\n", cfg.ExcludeUnverified)
		fmt.Fprintf(tw, "Exclude spam lists:\t%v\n", cfg.ExcludeSpam)
		fmt.Fprintf(tw, "Exclude retired:\t%v\n", cfg.ExcludeRetired)
		fmt.Fprintf(tw, "Exclude pastes:\t%v\n", cfg.ExcludePastes)
		fmt.Fprintf(tw, "Exclude stealer logs:\t%v\n", cfg.ExcludeStealerLogs)
		_ = tw.Flush()
		return ExitOK

	case "set":
		if len(subArgs) != 2 {
			fmt.Fprintln(a.Err, "Usage: hibp config set <key> <value>")
			return ExitError
		}
		key, val := subArgs[0], subArgs[1]
		if err := cfg.SetKey(key, val); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := cfg.Save(cfgPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving config: %v\n", err)
			return ExitError
		}
		displayVal := strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "api-key", "api_key":
			displayVal = config.MaskSecret(displayVal)
		case "data-file", "data_file":
			displayVal = config.ExpandPath(displayVal)
		}
		fmt.Fprintf(a.Out, "Config file: %s\nSet %s = %s\n", cfgPath, key, displayVal)
		return ExitOK

	case "unset":
		if len(subArgs) != 1 {
			fmt.Fprintln(a.Err, "Usage: hibp config unset <key>")
			return ExitError
		}
		if err := cfg.UnsetKey(subArgs[0]); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		if err := cfg.Save(cfgPath); err != nil {
			fmt.Fprintf(a.Err, "Error saving config: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Config file: %s\nUnset %s\n", cfgPath, subArgs[0])
		return ExitOK

	default:
		fmt.Fprintf(a.Err, "Unknown config subcommand %q.\n", sub)
		a.printCommandHelp("config")
		return ExitError
	}
}

func (a *App) cmdStatus(ctx context.Context, global GlobalOpts, args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	subCheck := fs.Bool("subscription", false, "query HIBP API for subscription status")
	if _, err := parseFlagsPermissive(fs, args); err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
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

	var unackBreaches, unackPastes, unackStealer, ackTotal int
	for _, f := range data.Findings {
		if f.IsAcknowledged() {
			ackTotal++
			continue
		}
		switch f.Kind {
		case store.KindBreach:
			unackBreaches++
		case store.KindPaste:
			unackPastes++
		case store.KindStealerLog:
			unackStealer++
		}
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Data file:\t%s\n", dataPath)
	fmt.Fprintf(tw, "People:\t%d\n", len(data.People))
	fmt.Fprintf(tw, "Tracked emails:\t%d\n", len(data.AllTrackedEmails()))
	fmt.Fprintf(tw, "Unacknowledged:\t%d (%d breach, %d paste, %d stealer log)\n",
		unackBreaches+unackPastes+unackStealer, unackBreaches, unackPastes, unackStealer)
	fmt.Fprintf(tw, "Acknowledged:\t%d\n", ackTotal)
	_ = tw.Flush()

	if *subCheck {
		apiKey, _ := cfg.ResolveAPIKey(global.APIKey)
		if apiKey == "" {
			fmt.Fprintln(a.Err, "\nError: no HIBP API key configured. Set HIBP_API_KEY or run 'hibp config set api-key <key>'.")
			return ExitError
		}
		client := a.NewHIBPClient(apiKey, cfg.ResolveAPIBaseURL(), nil)
		st, err := client.SubscriptionStatus(ctx)
		if err != nil {
			fmt.Fprintf(a.Err, "\nError querying subscription status: %v\n", err)
			return ExitError
		}
		fmt.Fprintln(a.Out)
		tw2 := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw2, "Subscription:\t%s\n", st.SubscriptionName)
		if st.Description != "" {
			fmt.Fprintf(tw2, "Description:\t%s\n", st.Description)
		}
		if st.SubscribedUntil != "" {
			fmt.Fprintf(tw2, "Valid until:\t%s\n", st.SubscribedUntil)
		}
		fmt.Fprintf(tw2, "Rate limit:\t%d RPM\n", st.Rpm)
		fmt.Fprintf(tw2, "Stealer logs:\t%v\n", st.IncludesStealerLogs)
		_ = tw2.Flush()
	}

	return ExitOK
}
