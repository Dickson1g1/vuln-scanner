package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/YOUR_USERNAME/vuln-scanner/config"
	"github.com/YOUR_USERNAME/vuln-scanner/parser"
	"github.com/YOUR_USERNAME/vuln-scanner/report"
	"github.com/YOUR_USERNAME/vuln-scanner/scanner"
	"github.com/YOUR_USERNAME/vuln-scanner/updater"
)

func main() {
	// Subcommand flags
	scanCmd   := flag.NewFlagSet("scan",   flag.ExitOnError)
	updateCmd := flag.NewFlagSet("update", flag.ExitOnError)

	// scan flags
	scanJSON     := scanCmd.Bool("json",    false, "Output findings as JSON")
	scanFile     := scanCmd.String("file",  "",    "requirements.txt or pyproject.toml path")
	scanSeverity := scanCmd.String("min-severity", "", "Minimum severity (LOW/MEDIUM/HIGH/CRITICAL)")

	// update flags
	updateDryRun := updateCmd.Bool("dry-run", false, "Show updates without writing files")
	updateFile   := updateCmd.String("file",  "",    "requirements.txt or pyproject.toml path")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Config error: %v\n", err)
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		scanCmd.Parse(os.Args[2:])
		if *scanSeverity != "" {
			cfg.MinSeverity = *scanSeverity
		}
		runScan(cfg, *scanFile, *scanJSON)

	case "update":
		updateCmd.Parse(os.Args[2:])
		runUpdate(cfg, *updateFile, *updateDryRun)

	default:
		printUsage()
		os.Exit(1)
	}
}

func runScan(cfg *config.Config, file string, asJSON bool) {
	deps, err := loadDeps(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading dependencies: %v\n", err)
		os.Exit(2)
	}

	fmt.Printf("Scanning %d dependencies against OSV.dev", len(deps))
	if cfg.NVDAPIKey != "" {
		fmt.Print(" + NVD")
	}
	if cfg.Rapid7APIKey != "" {
		fmt.Print(" + Rapid7")
	}
	fmt.Println("...")

	s        := scanner.New(cfg)
	findings, err := s.Scan(deps)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		os.Exit(2)
	}

	if asJSON {
		report.PrintJSON(findings)
	} else {
		report.PrintFindings(findings)
	}

	// Exit 1 if any HIGH or CRITICAL findings — useful as a CI gate
	for _, f := range findings {
		sev := f.OSVVuln.SeverityLabel()
		if sev == "HIGH" || sev == "CRITICAL" {
			os.Exit(1)
		}
	}
}

func runUpdate(cfg *config.Config, file string, dryRun bool) {
	deps, err := loadDeps(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading dependencies: %v\n", err)
		os.Exit(2)
	}

	fmt.Printf("Checking %d dependencies for updates...\n", len(deps))
	u       := updater.New(cfg)
	results, err := u.Update(deps, dryRun)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Update error: %v\n", err)
		os.Exit(2)
	}
	report.PrintUpdates(results, dryRun)
}

// loadDeps auto-detects file type from extension if no file is specified,
// trying requirements.txt then pyproject.toml in the current directory.
func loadDeps(file string) ([]parser.Dependency, error) {
	if file != "" {
		if file[len(file)-5:] == ".toml" {
			return parser.ParsePyproject(file)
		}
		return parser.ParseRequirements(file)
	}
	// Auto-detect
	if _, err := os.Stat("requirements.txt"); err == nil {
		return parser.ParseRequirements("requirements.txt")
	}
	if _, err := os.Stat("pyproject.toml"); err == nil {
		return parser.ParsePyproject("pyproject.toml")
	}
	return nil, fmt.Errorf("no requirements.txt or pyproject.toml found in current directory")
}

func printUsage() {
	fmt.Print(`
vuln-scanner — check Python dependencies against CVE databases

Usage:
  vuln-scanner scan   [--file FILE] [--min-severity LEVEL] [--json]
  vuln-scanner update [--file FILE] [--dry-run]

Commands:
  scan     Query OSV.dev (+ NVD + Rapid7 if configured) for known CVEs
  update   Update all dependencies to their latest stable versions

Options:
  --file FILE          requirements.txt or pyproject.toml (auto-detected if omitted)
  --min-severity LEVEL Filter by severity: LOW, MEDIUM, HIGH, CRITICAL (default LOW)
  --json               Output scan results as JSON
  --dry-run            Show updates without modifying files

Config (.angela.toml or [tool.angela] in pyproject.toml):
  osv_endpoint       = "https://api.osv.dev/v1"
  rapid7_api_key     = ""          # https://www.rapid7.com/products/insightvm/
  nvd_api_key        = ""          # https://nvd.nist.gov/developers/request-an-api-key
  concurrent_queries = 10
  cache_dir          = ".vuln-cache"
  min_severity       = "LOW"
  ignore_cves        = []

`)
}
# Build
go build -o vuln-scanner .

# Scan current directory (auto-detects requirements.txt or pyproject.toml)
./vuln-scanner scan

# Scan with minimum HIGH severity only
./vuln-scanner scan --min-severity HIGH

# Check for available updates (dry run)
./vuln-scanner update --dry-run

# Apply updates
./vuln-scanner update

# JSON output for CI
./vuln-scanner scan --json | jq '.[] | {package:.Package.Name, cve:.OSVVuln.ID}'
