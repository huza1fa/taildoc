package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/huza1fa/taildoc/internal/collector"
	"github.com/huza1fa/taildoc/internal/snapshot"
	"github.com/huza1fa/taildoc/internal/tailnet"
	"github.com/huza1fa/taildoc/internal/tighten"
)

func runTighten(ctx context.Context, args []string) error {
	fs := newFlagSet("tighten")
	days := fs.Int("days", 30, "days of flow logs to read, 1 to 30")
	snapshotPath := fs.String("snapshot", "", "use a saved snapshot instead of collecting the policy and devices")
	flowsPath := fs.String("flows", "", "use a saved flow log API response instead of reading live logs")
	output := fs.String("output", "text", "output format: text, json, or policy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: taildoc tighten [--days N] [--snapshot FILE] [--flows FILE] [--output text|json|policy]")
	}
	if *output != "text" && *output != "json" && *output != "policy" {
		return usageErrorf("unknown tighten output %q (want text, json, or policy)", *output)
	}
	if *days < 1 || *days > 30 {
		return usageErrorf("--days must be from 1 to 30; Tailscale keeps flow logs for 30 days")
	}

	var t *tailnet.Tailnet
	var err error
	if *snapshotPath != "" {
		t, err = snapshot.Load(*snapshotPath)
	} else {
		// Reading logs can take minutes, but collecting the inventory should not.
		collectCtx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		t, err = collect(collectCtx)
	}
	if err != nil {
		return err
	}

	analyzer := tighten.NewAnalyzer(t)
	if *flowsPath != "" {
		f, err := os.Open(*flowsPath)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := tighten.ReadFlows(f, analyzer.Add); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(os.Stderr, "Reading %d day(s) of flow logs; this can take a few minutes on a busy tailnet...\n", *days)
		now := time.Now().UTC()
		if err := collector.CollectFlows(ctx, now.AddDate(0, 0, -*days), now, analyzer.Add); err != nil {
			return err
		}
	}
	report, err := analyzer.Report(ctx)
	if err != nil {
		return err
	}

	switch *output {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "policy":
		text, err := report.Policy.HuJSON()
		if err != nil {
			return err
		}
		fmt.Print(text)
		for _, note := range report.Notes {
			fmt.Fprintf(os.Stderr, "Note: %s\n", terminalText(note))
		}
		return nil
	}
	printTighten(report)
	return nil
}

func printTighten(r tighten.Report) {
	fmt.Println("Policy compared with observed traffic (no changes applied)")
	fmt.Printf("Logs from %s to %s: %d record(s), %d of %d device(s) reporting\n",
		r.From.Format("2006-01-02"), r.To.Format("2006-01-02"), r.Records, r.ReportingDevices, r.Devices)

	counts := map[string]int{}
	for _, rule := range r.Rules {
		counts[rule.Status]++
	}
	fmt.Printf("\nRules (%d narrow, %d unused, %d redundant, %d unchanged, %d kept)\n",
		counts[tighten.Narrow], counts[tighten.Unused], counts[tighten.Redundant], counts[tighten.Unchanged], counts[tighten.Kept])
	for _, rule := range r.Rules {
		fmt.Printf("  %s: %s\n", rule.Status, terminalText(rule.Rule))
		if rule.Reason != "" {
			fmt.Printf("      because %s\n", terminalText(rule.Reason))
		}
		for _, replacement := range rule.Replacement {
			fmt.Printf("      => %s\n", terminalText(replacement))
		}
	}

	fmt.Printf("\nAccess removed between devices (%d)\n", len(r.AccessRemoved))
	const shown = 20
	for i, c := range r.AccessRemoved {
		if i == shown {
			fmt.Printf("  ... and %d more (see --output json)\n", len(r.AccessRemoved)-shown)
			break
		}
		fmt.Printf("  %s -> %s %s/%s\n", terminalText(c.Source), terminalText(c.Destination), c.Protocol, c.Ports)
	}
	fmt.Printf("\nReplayed %d distinct connection(s) seen under these rules: all still allowed.\n", r.Connections)
	fmt.Println("\nNotes")
	for _, note := range r.Notes {
		fmt.Printf("  - %s\n", terminalText(note))
	}
	fmt.Println("\nRun again with --output policy to get the proposed rules.")
}
