package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/YOUR_USERNAME/vuln-scanner/scanner"
	"github.com/YOUR_USERNAME/vuln-scanner/updater"
)

// ANSI color codes — keeping it simple without a library dependency.
const (
	reset    = "\033[0m"
	bold     = "\033[1m"
	dim      = "\033[2m"
	red      = "\033[31m"
	green    = "\033[32m"
	yellow   = "\033[33m"
	cyan     = "\033[36m"
	magenta  = "\033[35m"
	boldRed  = "\033[1;31m"
)

// severityColor maps severity labels to ANSI color codes.
var severityColor = map[string]string{
	"CRITICAL": boldRed,
	"HIGH":     red,
	"MEDIUM":   yellow,
	"LOW":      cyan,
	"UNKNOWN":  dim,
}

// PrintFindings renders CVE findings to stdout.
func PrintFindings(findings []scanner.Finding) {
	if len(findings) == 0 {
		fmt.Printf("%s✔ No vulnerabilities found.%s\n\n", green, reset)
		return
	}

	fmt.Printf("\n%s%d vulnerabilities found:%s\n", bold, len(findings), reset)
	fmt.Println(strings.Repeat("─", 60))

	for _, f := range findings {
		sev   := f.OSVVuln.SeverityLabel()
		color := severityColor[sev]

		fmt.Printf("\n%s%s%s  %s%s@%s%s\n",
			color, sev, reset,
			bold, f.Package.Name, f.Package.Version, reset)
		fmt.Printf("  %sID:%s %s\n", dim, reset, f.OSVVuln.ID)

		// Print CVE aliases
		if cves := f.OSVVuln.CVEIDs(); len(cves) > 0 {
			fmt.Printf("  %sCVEs:%s %s\n", dim, reset, strings.Join(cves, ", "))
		}

		// Print summary
		if f.OSVVuln.Summary != "" {
			fmt.Printf("  %sSummary:%s %s\n", dim, reset, f.OSVVuln.Summary)
		}

		// Print enriched data if available
		if f.Enriched != nil {
			e := f.Enriched
			if e.CVSSv3Score > 0 {
				fmt.Printf("  %sCVSS v3:%s %.1f (%s)\n",
					dim, reset, e.CVSSv3Score, e.Severity)
			}
			if len(e.CWEs) > 0 {
				fmt.Printf("  %sCWEs:%s %s\n", dim, reset, strings.Join(e.CWEs, ", "))
			}
			if e.ExploitAvail {
				fmt.Printf("  %s⚠ EXPLOIT AVAILABLE%s", boldRed, reset)
				if e.MetasploitMod != "" {
					fmt.Printf(" (Metasploit: %s)", e.MetasploitMod)
				}
				fmt.Println()
			}
			if e.NVDURL != "" {
				fmt.Printf("  %sNVD:%s %s\n", dim, reset, e.NVDURL)
			}
			if e.Rapid7URL != "" {
				fmt.Printf("  %sRapid7:%s %s\n", dim, reset, e.Rapid7URL)
			}
		}

		// Print fixed-in version from OSV affected ranges
		for _, affected := range f.OSVVuln.Affected {
			for _, r := range affected.Ranges {
				for _, ev := range r.Events {
					if ev.Fixed != "" {
						fmt.Printf("  %sFixed in:%s %s\n",
							dim, reset, ev.Fixed)
					}
				}
			}
		}
	}
	fmt.Println()
}

// PrintUpdates renders the results of a dependency update pass.
func PrintUpdates(results []updater.UpdateResult, dryRun bool) {
	updated := 0
	for _, r := range results {
		if r.Error != nil {
			fmt.Fprintf(os.Stderr, "  %s✘ %s: %v%s\n",
				red, r.Name, r.Error, reset)
			continue
		}
		if r.Updated {
			updated++
			verb := "Updated"
			if dryRun {
				verb = "Would update"
			}
			fmt.Printf("  %s%s%s %s%s%s → %s%s%s\n",
				green, verb, reset,
				bold, r.Name, reset,
				cyan, r.NewVersion, reset)
		} else {
			fmt.Printf("  %s✔ %s already at latest (%s)%s\n",
				dim, r.Name, r.OldVersion, reset)
		}
	}
	fmt.Printf("\n%s%d package(s) %s.%s\n\n",
		bold, updated,
		map[bool]string{true: "would be updated", false: "updated"}[dryRun],
		reset)
}

// PrintJSON outputs all findings as a JSON array to stdout.
// Useful for CI pipelines that need machine-readable output.
func PrintJSON(findings []scanner.Finding) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}
