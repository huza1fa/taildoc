// Package cli implements Taildoc's commands.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"time"

	"github.com/huza1fa/taildoc/internal/collector"
	"github.com/huza1fa/taildoc/internal/tailnet"
)

// Version is set at build time via -ldflags "-X ...cli.Version=vX.Y.Z".
var Version = "dev"

// versionString prefers the release ldflag and falls back to the module version
// embedded by `go install`, which has no ldflags.
func versionString() string {
	if Version != "dev" {
		return Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return Version
}

// Run executes the CLI with the given arguments and returns an exit code.
func Run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}

	if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
		if help, ok := cmdHelp[args[0]]; ok {
			fmt.Print(help)
			return 0
		}
	}
	baseCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := commandContext(baseCtx, args[0])
	defer cancel()

	var err error
	switch args[0] {
	case "inventory":
		err = runInventory(ctx, args[1:])
	case "audit":
		err = runAudit(ctx, args[1:])
	case "explain":
		err = runExplain(ctx, args[1:])
	case "find":
		err = runFind(ctx, args[1:])
	case "show":
		err = runShow(ctx, args[1:])
	case "diff":
		err = runDiff(ctx, args[1:])
	case "plan":
		err = runPlan(ctx, args[1:])
	case "tighten":
		err = runTighten(ctx, args[1:])
	case "snapshot":
		err = runSnapshot(ctx, args[1:])
	case "graph":
		err = runGraph(ctx, args[1:])
	case "history":
		err = runHistory(ctx, args[1:])
	case "ui":
		err = runUI(ctx, args[1:])
	case "auth":
		err = runAuth(ctx, args[1:])
	case "completion":
		err = runCompletion(args[1:])
	case "doctor":
		err = runDoctor(ctx, args[1:])
	case "watch":
		err = runWatch(ctx, args[1:])
	case "help", "-h", "--help":
		if len(args) > 1 {
			if text, ok := cmdHelp[args[1]]; ok {
				fmt.Print(text)
				return 0
			}
			fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[1])
			usage()
			return 2
		}
		usage()
		return 0
	case "--version", "-v", "version":
		fmt.Printf("taildoc %s\n", versionString())
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if errors.Is(err, errUsage) || strings.HasPrefix(err.Error(), "usage:") {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if errors.Is(err, ErrSeverityExceeded) {
			fmt.Fprintln(os.Stderr, "error: findings met or exceeded --fail-on threshold")
			return 3
		}
		if errors.Is(err, ErrDoctorFailed) {
			return 1
		}
		if errors.Is(err, ErrPlanFailed) {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 3
		}
		if errors.Is(err, ErrAccessDenied) {
			return 4
		}
		if errors.Is(err, ErrAccessUnknown) {
			return 5
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

// commandContext gives one-shot commands a bounded lifetime while allowing
// watch to continue until the user interrupts it. auth waits on a person
// creating a key, and tighten may stream a month of logs, so they bound only
// their own API calls.
func commandContext(base context.Context, command string) (context.Context, context.CancelFunc) {
	if command == "watch" || command == "ui" || command == "auth" || command == "tighten" {
		return base, func() {}
	}
	return context.WithTimeout(base, 60*time.Second)
}

func usage() {
	fmt.Print(`taildoc — operational visibility and explainable policy analysis for Tailscale

Usage:
  taildoc <command> [flags]

Commands:
  auth login|status|logout            Connect to your tailnet (API key or OAuth client)
  inventory                           Show a normalized view of the tailnet
   audit                               Analyze the tailnet for problems
       --output text|json|sarif|markdown   Output format (default text)
       --fail-on info|low|medium|high      Exit 3 if findings meet threshold
       --snapshot file                     Analyze saved data instead of live data
  explain <source> <dest[:port]>      Explain access between two resources
  find [--snapshot file] <query>      Search devices, users, tags, groups, and hosts
  show [--snapshot file] <resource>   Show a resource and its related policy
  snapshot [--output file]            Save a tailnet snapshot to JSON
  diff [--impact] <old.json> [new.json]  Compare snapshots and optional access impact
  plan --snapshot FILE --policy FILE  Preview a replacement policy offline
  tighten [--days N]                  Propose smaller rules from observed traffic
   graph                               Render grant relationships
       --format mermaid|dot                Diagram format (default mermaid)
       --output file                       Write to file instead of stdout
       --snapshot file                     Render saved data instead of live data
  history                             Finding lifecycle over time
      --db path                           SQLite database (default: taildoc config dir)
      --limit N --status STATUS           Limit runs; filter finding lifecycle
      --record                            Audit now and store results
      --prune N                           Keep only the newest N runs
  ui                                  Interactive terminal dashboard
      [--snapshot file]                   Browse a saved snapshot instead of live
  completion <bash|zsh|fish|powershell>  Generate shell completion
  doctor [--check-api] [--collect]     Check local setup and optional API readiness
  watch [--interval 30s] [--once]      Follow live inventory changes until interrupted

First run:
  Run "taildoc auth login" to connect interactively, or set TS_ACCESS_TOKEN.
  API keys: https://login.tailscale.com/admin/settings/keys
  OAuth clients: https://login.tailscale.com/admin/settings/oauth

Exit codes:
  0 success    1 error    2 bad usage    3 findings or plan met --fail-on
  With explain --exit-code: 4 denied    5 cannot determine

More help:
  taildoc help <command> shows flags for a single command.
`)
}

var cmdHelp = map[string]string{
	"tighten": `taildoc tighten — propose smaller access rules based on observed traffic

Usage:
  taildoc tighten [--days N] [--snapshot FILE] [--flows FILE]
                  [--output text|json|policy]

Compares each access rule with Tailscale's network flow logs, reports what was
never used, and proposes rules that keep the traffic seen. Nothing is applied.

Flow logs need a Premium or Enterprise plan, must be turned on in the admin
console, and are kept for 30 days. The credentials need the logs:network:read
scope. --flows reads a saved API response instead; with --snapshot, the command
is then entirely offline.

Each rule is reported as:
  narrow      used, but allows more than was seen; a replacement is shown
  unused      no traffic matched
  redundant   more specific rules already allow all its traffic
  unchanged   everything it lists was used
  kept        cannot be judged (posture, via, app capabilities, unsupported
              selectors), so it is carried over as it is

The proposal never adds access, and every connection seen is replayed against
it first. Logs do not show who opened a connection: when that is unclear, access
is kept in both directions. Rarely used access may not appear, so review every
removal.

--output policy prints replacement acls and grants sections. Put them in a copy
of your policy file, then check it with "taildoc plan".
`,
	"plan": `taildoc plan — preview a proposed replacement policy without applying it

Usage:
  taildoc plan --snapshot FILE --policy FILE [--output text|json]
               [--source DEVICE] [--destination DEVICE] [--port PORT]
               [--proto tcp,udp,sctp] [--fail-on CONDITIONS]

Both files are required. The complete HuJSON policy replaces the snapshot's
policy in memory; inventory, device tags, and route approvals remain unchanged.
Shows policy differences and gained/lost/uncertain packet access between
distinct collected devices. TCP and UDP are compared by default.

Entirely offline: no credentials, API calls, file writes, or policy deployment.
This is not Tailscale validation, a policy test runner, or a connectivity test.
Unsupported selectors, posture, and via constraints remain unknown. SSH,
application capabilities, service/subnet destinations, and runtime state are
not evaluated. Unknown evaluations are counted even when unchanged.

The policy's tests section is run against the proposal with the local
evaluator. --fail-on takes a comma-separated list and exits 3 when any applies:
gained, lost, uncertain (access changes), unknown (any unknown evaluation or
test), tests (a failed test).

Policies are limited to 4 MiB and 128 nesting levels. Duplicate keys, nulls,
unknown sections/rule fields, and malformed packet rules are rejected.
Without --fail-on, exit 0 means the preview completed, not that deploying the
policy is safe.
`,
	"auth": `taildoc auth — connect to your tailnet

Usage:
  taildoc auth login  [--apikey-stdin | --oauth-client-id ID --oauth-client-secret-stdin] [--tailnet NAME]
  taildoc auth status
  taildoc auth logout

Credentials are verified against the live API before being saved to the user
config directory with mode 0600 (on Linux, ~/.config/taildoc/config.json).
TS_ACCESS_TOKEN takes precedence over the stored config.
`,
	"inventory": `taildoc inventory — normalized view of users, devices, groups, grants, and routers

Usage:
  taildoc inventory [--snapshot FILE] [--output text|json]
`,
	"audit": `taildoc audit — analyze the tailnet and produce explainable findings

Usage:
  taildoc audit [--output FORMAT] [--fail-on SEVERITY] [--snapshot FILE] [--only CHECKS] [--exclude CHECKS]

Auth keys and tailnet settings are read when the credentials allow it; anything
unreadable is reported as a collection-gaps finding and its checks are skipped.

Flags:
  --output text|json|sarif|markdown   Output format (default text)
  --fail-on info|low|medium|high      Exit with code 3 when findings meet or
                                      exceed this severity (default none)
  --only a,b --exclude c              Run/skip named checks (see --list-checks)
  --list-checks                       List available check names

Examples:
  taildoc audit --fail-on high        CI gate: fail on any high finding
  taildoc audit --output sarif        Upload result to GitHub code scanning
                                      (findings are anchored to policy.hujson)
  taildoc audit --only broad-grants,orphaned-tags
`,
	"explain": `taildoc explain — explain access between two resources

Usage:
  taildoc explain [--snapshot FILE] [--proto PROTO] [--json] [--exit-code]
                  <source> <destination[:port]>

--exit-code exits 4 when denied and 5 when it cannot be determined.
Source is a device hostname, IP, tag, or user login. Destination may add a port,
e.g. "db-prod:5432". Concrete destination IPs and host aliases are supported.
A tag destination evaluates that selector; use a device name to include its
IP addresses and other tags. Omitted port/protocol asks if any path is allowed.
A hostname shared by several devices is an error; use a DNS name or IP.
Unsupported selectors, posture, and routing conditions report uncertainty.
`,
	"find": `taildoc find — quickly locate a tailnet resource

Usage:
  taildoc find [--snapshot FILE] <query>

Searches hostnames, DNS names, Tailscale IPs, users, tags, groups, and host
aliases. Matches are case-insensitive substrings with fuzzy matching as a
fallback. Use "taildoc show <resource>" to drill into a result.
`,
	"show": `taildoc show — show a device, user, tag, group, or host alias

Usage:
  taildoc show [--snapshot FILE] <resource>

Shows related ownership, devices, group membership, routes, and policy grants.
Use "taildoc find <query>" when you do not know the exact resource name.
`,
	"snapshot": `taildoc snapshot — save the current tailnet state to JSON

Usage:
  taildoc snapshot [--output FILE]

Without --output, writes taildoc-snapshot-<timestamp>.json to the current
directory and prints its path.
`,
	"diff": `taildoc diff — compare two snapshots

Usage:
  taildoc diff [--impact] [--output text|json] [--source DEVICE] [--destination DEVICE]
             [--port PORT] [--proto tcp,udp,sctp] <old.json> [new.json]

With one argument, compares the saved snapshot against live tailnet data.
--impact reports gained, lost, or uncertain packet access for collected devices.
The default scope covers TCP and UDP ports 0-65535, excluding self-pairs.
Use --source, --destination, and --port to narrow larger comparisons.
Impact is limited to 1,000,000 evaluations; it does not test runtime connectivity.
`,
	"graph": `taildoc graph — render grant relationships as a diagram

Usage:
  taildoc graph [--format mermaid|dot] [--output FILE] [--snapshot FILE]

Mermaid output pastes directly into GitHub markdown; dot renders with Graphviz.
`,
	"history": `taildoc history — finding lifecycle over time

Usage:
  taildoc history [--db PATH] [--record [--snapshot FILE]] [--output text|json]
                  [--limit N] [--since RFC3339] [--status STATUS]
                  [--severity high|medium|low|info] [--check NAME] [--prune N]

The database defaults to history.db in the taildoc config directory.
--prune keeps the newest N runs, alone or with --record; a finding seen only in
pruned runs counts as new, not reopened, if it returns.
--record audits and stores a run, with new/ongoing/resolved/reopened findings.
--snapshot audits saved data with --record; otherwise collection is live.
--limit defaults to the 10 most recent runs; 0 shows all runs.
--status accepts new, ongoing, resolved, or reopened.
--since filters run timestamps. Finding filters apply after the run limit.
Display filters cannot be combined with --record.
`,
	"ui": `taildoc ui — interactive terminal dashboard

Usage:
  taildoc ui [--snapshot FILE]

Tabs: overview with findings, device table, grant graph.
Keys: 1-3/tab switch · enter details · esc close · q quit.
Devices: / search by name, IP, owner, OS, or tag · s sort.
Access: e chooses the selected device as source; select a destination and
press Enter, enter port/protocol, then Enter to evaluate. Tab switches fields.
r refreshes live data or reloads --snapshot; failed refreshes retain data.
The status bar shows when the displayed data was collected.

With --snapshot, browses a saved snapshot file instead of live data.
`,
	"doctor": `taildoc doctor — check Taildoc setup without exposing credentials

Usage:
  taildoc doctor [--check-api] [--collect]

By default, checks credential availability, config parsing, and permissions
locally. --check-api verifies credentials with a read-only API request.
--collect exercises the full live collection required by inventory and audit.
`,
	"watch": `taildoc watch — follow inventory changes

Usage:
  taildoc watch [--interval DURATION] [--once]

Collects a baseline, then prints only inventory and policy changes. It makes
read-only API calls and keeps no files. Press Ctrl-C to stop.
`,
	"completion": `taildoc completion — generate shell completion

Usage:
  taildoc completion <bash|zsh|fish|powershell>

Examples:
  source <(taildoc completion bash)
  taildoc completion zsh > "${fpath[1]}/_taildoc"
  taildoc completion fish > ~/.config/fish/completions/taildoc.fish
  taildoc completion powershell | Out-String | Invoke-Expression   # add to $PROFILE
`,
}

func collect(ctx context.Context) (*tailnet.Tailnet, error) {
	return collector.Collect(ctx)
}

var errUsage = errors.New("invalid command usage")

type commandFlags struct{ *flag.FlagSet }

func (f *commandFlags) Parse(args []string) error {
	if err := f.FlagSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	return nil
}
func usageErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}
func newFlagSet(name string) *commandFlags {
	return &commandFlags{flag.NewFlagSet(name, flag.ContinueOnError)}
}
