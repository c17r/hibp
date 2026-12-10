package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"hibp/internal/config"
	"hibp/internal/hibp"
)

const (
	ExitOK       = 0
	ExitError    = 1
	ExitFindings = 2
)

type GlobalOpts struct {
	DataFile   string
	ConfigFile string
	APIKey     string
	NoColor    bool
}

type App struct {
	In            io.Reader
	Out           io.Writer
	Err           io.Writer
	Version       string
	Now           func() time.Time
	IsStdoutTTY   func() bool
	IsStderrTTY   func() bool
	IsStdinTTY    func() bool
	NewHIBPClient func(apiKey, baseURL string, onRateWait func(time.Duration, int)) *hibp.Client
}

func NewApp(version string) *App {
	return &App{
		In:          os.Stdin,
		Out:         os.Stdout,
		Err:         os.Stderr,
		Version:     version,
		Now:         time.Now,
		IsStdoutTTY: func() bool { return isCharDevice(os.Stdout) },
		IsStderrTTY: func() bool { return isCharDevice(os.Stderr) },
		IsStdinTTY:  func() bool { return isCharDevice(os.Stdin) },
		NewHIBPClient: func(apiKey, baseURL string, onRateWait func(time.Duration, int)) *hibp.Client {
			return hibp.NewClient(
				apiKey,
				hibp.WithBaseURL(baseURL),
				hibp.WithUserAgent("hibp-cli/"+version),
				hibp.WithRateWaitCallback(onRateWait),
			)
		},
	}
}

func isCharDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (a *App) useColor(noColorFlag bool) bool {
	if noColorFlag {
		return false
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return a.IsStdoutTTY != nil && a.IsStdoutTTY()
}

func (a *App) Run(ctx context.Context, args []string) int {
	global, rest, err := extractGlobalFlags(args)
	if err != nil {
		fmt.Fprintf(a.Err, "Error: %v\n", err)
		return ExitError
	}

	if len(rest) == 0 {
		a.printRootHelp()
		return ExitOK
	}

	cmd := strings.ToLower(rest[0])
	cmdArgs := rest[1:]

	switch cmd {
	case "help", "-h", "--help":
		if len(cmdArgs) > 0 {
			a.printCommandHelp(cmdArgs[0])
		} else {
			a.printRootHelp()
		}
		return ExitOK
	case "version", "-v", "--version":
		fmt.Fprintf(a.Out, "hibp %s\n", a.Version)
		return ExitOK
	case "check":
		return a.cmdCheck(ctx, global, cmdArgs)
	case "report":
		return a.cmdReport(global, cmdArgs)
	case "ack":
		return a.cmdAck(global, cmdArgs)
	case "unack":
		return a.cmdUnack(global, cmdArgs)
	case "status":
		return a.cmdStatus(ctx, global, cmdArgs)
	case "person", "people":
		return a.cmdPerson(global, cmdArgs)
	case "email", "emails":
		return a.cmdEmail(global, cmdArgs)
	case "config":
		return a.cmdConfig(global, cmdArgs)
	default:
		fmt.Fprintf(a.Err, "Unknown command %q. Run 'hibp help' for usage.\n", rest[0])
		return ExitError
	}
}

func (a *App) loadConfig(global GlobalOpts) (cfg *config.Config, cfgPath string, err error) {
	if strings.TrimSpace(global.ConfigFile) != "" {
		cfgPath = config.ExpandPath(global.ConfigFile)
	} else {
		cfgPath, err = config.DefaultConfigPath()
		if err != nil {
			return nil, "", err
		}
	}
	cfg, err = config.Load(cfgPath)
	if err != nil {
		return nil, cfgPath, err
	}
	return cfg, cfgPath, nil
}

// extractGlobalFlags pulls global flags from anywhere in args while preserving
// all command-specific flags and positional arguments.
func extractGlobalFlags(args []string) (GlobalOpts, []string, error) {
	var g GlobalOpts
	var rest []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case arg == "--no-color":
			g.NoColor = true
		case arg == "--data":
			if i+1 >= len(args) {
				return g, nil, errors.New("--data requires a file path")
			}
			i++
			g.DataFile = args[i]
		case strings.HasPrefix(arg, "--data="):
			g.DataFile = strings.TrimPrefix(arg, "--data=")
		case arg == "--config":
			if i+1 >= len(args) {
				return g, nil, errors.New("--config requires a file path")
			}
			i++
			g.ConfigFile = args[i]
		case strings.HasPrefix(arg, "--config="):
			g.ConfigFile = strings.TrimPrefix(arg, "--config=")
		case arg == "--api-key":
			if i+1 >= len(args) {
				return g, nil, errors.New("--api-key requires a value")
			}
			i++
			g.APIKey = args[i]
		case strings.HasPrefix(arg, "--api-key="):
			g.APIKey = strings.TrimPrefix(arg, "--api-key=")
		default:
			rest = append(rest, arg)
		}
	}
	return g, rest, nil
}

// parseFlagsPermissive parses flags that may appear before or after positional arguments.
func parseFlagsPermissive(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			break
		}
		if rem[0] == "--" {
			pos = append(pos, rem[1:]...)
			break
		}
		// Consume one positional argument and continue parsing any trailing flags.
		pos = append(pos, rem[0])
		args = rem[1:]
	}
	return pos, nil
}

func (a *App) printRootHelp() {
	fmt.Fprintf(a.Out, `hibp - Cross-platform Have I Been Pwned breach tracker

Usage:
  hibp <command> [subcommand] [flags]

Core commands:
  check       Query HIBP API (breaches, pastes, stealer logs) and print report
  report      Display report of unacknowledged findings from stored data
  ack         Acknowledge findings (by ID, by filter, or interactively)
  unack       Mark acknowledged findings as unacknowledged again
  status      Show tracked people/email summary and optional subscription status

Management commands:
  person      Manage people (add, remove, rename, list)
  email       Manage email addresses for people (add, remove, list)
  config      View or change local configuration (api-key, data-file, filters)
  version     Print version information
  help        Show help for a command

Global flags:
  --data <path>      Path to shared data file (overrides HIBP_DATA_FILE and config)
  --config <path>    Path to config file (overrides HIBP_CONFIG_FILE)
  --api-key <key>    HIBP API key (overrides HIBP_API_KEY and config)
  --no-color         Disable colored terminal output

Quick start:
  hibp config set data-file /path/to/shared-drive/hibp-data.json
  hibp config set api-key YOUR_HIBP_API_KEY   # or export HIBP_API_KEY=...
  hibp person add "Alice" alice@example.com alice@work.com
  hibp check
  hibp ack

Run 'hibp help <command>' for details on any command.
`)
}

func (a *App) printCommandHelp(cmd string) {
	switch strings.ToLower(cmd) {
	case "check":
		fmt.Fprint(a.Out, `Usage: hibp check [flags]

Queries the Have I Been Pwned API v3 for all tracked email addresses
(breaches, pastes, and stealer logs when supported by your subscription),
saves findings to the shared data file, and prints a report grouped by person
containing all unacknowledged items.

Flags:
  --person <name>         Only check and report emails for this person
  --email <addr>          Only check and report this specific email address
  --format text|json      Output format (default: text)
  --details               Include full breach descriptions in text output
  --compact               One-line-per-finding text output
  -q, --quiet             Print nothing unless there are unacknowledged findings (cron-friendly)
  --fail-on-findings      Exit with status code 2 when unacknowledged findings exist
  --verbose               Print per-email progress to stderr
  --exclude-unverified    Exclude unverified breaches from the report
  --exclude-spam          Exclude spam lists from the report
  --exclude-retired       Exclude retired breaches from the report
  --exclude-pastes        Exclude pastes from check and report
  --exclude-stealer-logs  Exclude stealer logs from check and report
`)
	case "report":
		fmt.Fprint(a.Out, `Usage: hibp report [flags]

Prints a report from the stored data file without querying the HIBP API.

Flags:
  --person <name>         Filter report to one person
  --email <addr>          Filter report to one email address
  --all                   Include both unacknowledged and acknowledged findings
  --acknowledged          Show only acknowledged findings
  --format text|json      Output format (default: text)
  --details               Include full breach descriptions in text output
  --compact               One-line-per-finding text output
  -q, --quiet             Print nothing unless there are matching findings
  --fail-on-findings      Exit with status code 2 when matching findings exist
  --exclude-unverified    Exclude unverified breaches
  --exclude-spam          Exclude spam lists
  --exclude-retired       Exclude retired breaches
  --exclude-pastes        Exclude pastes
  --exclude-stealer-logs  Exclude stealer logs
`)
	case "ack":
		fmt.Fprint(a.Out, `Usage: hibp ack [id...] [flags]

Acknowledges one or more findings so they no longer appear in reports.
If called with no IDs and no filter flags, starts an interactive review.

Examples:
  hibp ack                              Interactive review of unacknowledged items
  hibp ack a3f91c2b 7d20e41a            Acknowledge specific items (4+ char prefix OK)
  hibp ack a3f9 --note "Changed pw"     Acknowledge with a note
  hibp ack --person "Alice"             Acknowledge all unacknowledged items for Alice
  hibp ack --email alice@example.com    Acknowledge all items for one email
  hibp ack --all --note "Baseline"      Acknowledge all unacknowledged items

Flags:
  --note <text>           Optional note recorded with the acknowledgment
  --person <name>         Acknowledge all unacknowledged items for this person
  --email <addr>          Acknowledge all unacknowledged items for this email
  --kind <kind>           Restrict filter to: breach, paste, or stealer_log
  --all                   Acknowledge all unacknowledged items
  -i, --interactive       Force interactive review mode
  --details               Show full breach descriptions automatically in interactive mode
                          (you can also press 'd' on any item during interactive review)
`)
	case "unack":
		fmt.Fprint(a.Out, `Usage: hibp unack <id...>

Marks one or more previously acknowledged findings as unacknowledged again.
`)
	case "person", "people":
		fmt.Fprint(a.Out, `Usage:
  hibp person add <name> [email...]     Add a person with optional email addresses
  hibp person remove <name> [--purge]   Remove a person (--purge also deletes orphaned findings)
  hibp person rename <old> <new>        Rename a person
  hibp person list                      List all people and their email addresses
`)
	case "email", "emails":
		fmt.Fprint(a.Out, `Usage:
  hibp email add <person> <email...>              Add email address(es) to a person
  hibp email remove <person> <email...> [--purge] Remove email address(es) from a person
  hibp email list [person]                        List tracked email addresses
`)
	case "config":
		fmt.Fprint(a.Out, `Usage:
  hibp config show [--reveal]      Show active configuration and file paths
  hibp config set <key> <value>    Set a local configuration value
  hibp config unset <key>          Clear a local configuration value

Valid keys:
  api-key               HIBP paid API key (stored locally with 0600 permissions)
  data-file             Path to shared JSON data file (e.g. on a shared drive)
  api-base-url          Override HIBP API base URL
  exclude-unverified    true|false (default: false)
  exclude-spam          true|false (default: false)
  exclude-retired       true|false (default: false)
  exclude-pastes        true|false (default: false)
  exclude-stealer-logs  true|false (default: false)
`)
	case "status":
		fmt.Fprint(a.Out, `Usage: hibp status [--subscription]

Shows data file location, tracked people/emails, unacknowledged finding counts,
and (with --subscription) live HIBP API subscription details and rate limits.
`)
	default:
		fmt.Fprintf(a.Out, "No help topic for %q.\n\n", cmd)
		a.printRootHelp()
	}
}
