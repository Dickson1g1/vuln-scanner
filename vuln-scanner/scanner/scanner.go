package scanner

import (
	"fmt"
	"sync"

	"github.com/YOUR_USERNAME/vuln-scanner/config"
	"github.com/YOUR_USERNAME/vuln-scanner/parser"
)

// Finding is a confirmed vulnerability for a specific package version.
type Finding struct {
	Package  parser.Dependency
	OSVVuln  OSVVuln
	Enriched *EnrichedCVE // nil if enrichment was skipped or failed
}

// Scanner orchestrates CVE lookups for a list of dependencies.
type Scanner struct {
	cfg        *config.Config
	osvClient  *OSVClient
	enrichClient *EnrichmentClient
}

// New creates a Scanner from a loaded config.
func New(cfg *config.Config) *Scanner {
	return &Scanner{
		cfg:          cfg,
		osvClient:    NewOSVClient(cfg.OSVEndpoint),
		enrichClient: NewEnrichmentClient(cfg.NVDAPIKey, cfg.Rapid7APIKey),
	}
}

// Scan checks all dependencies against OSV.dev and enriches findings.
// Uses a semaphore pattern to limit concurrent HTTP requests to cfg.ConcurrentQueries.
//
// Semaphore pattern in Go:
//   A buffered channel of size N acts as a counting semaphore.
//   Sending to it "acquires" a slot; receiving "releases" it.
//   When the channel is full, senders block until a slot is freed.
//   This bounds the number of goroutines doing HTTP I/O simultaneously.
func (s *Scanner) Scan(deps []parser.Dependency) ([]Finding, error) {
	// sem is a buffered channel acting as a semaphore.
	// Capacity = max concurrent OSV queries.
	sem := make(chan struct{}, s.cfg.ConcurrentQueries)

	var (
		mu       sync.Mutex   // protects the findings slice from concurrent writes
		findings []Finding
		wg       sync.WaitGroup
	)

	for _, dep := range deps {
		dep := dep // capture loop variable (Go <1.22 requires this)
		wg.Add(1)

		// Acquire semaphore slot — blocks if ConcurrentQueries are already running
		sem <- struct{}{}

		go func() {
			defer wg.Done()
			defer func() { <-sem }() // release slot when done

			vulns, err := s.osvClient.QueryPackage(dep.Name, dep.Version)
			if err != nil {
				fmt.Printf("  [warn] OSV query failed for %s@%s: %v\n",
					dep.Name, dep.Version, err)
				return
			}

			for _, vuln := range vulns {
				// Check if this CVE is in the user's ignore list
				if s.isIgnored(vuln) {
					continue
				}

				// Check minimum severity threshold
				if !s.meetsMinSeverity(vuln.SeverityLabel()) {
					continue
				}

				finding := Finding{Package: dep, OSVVuln: vuln}

				// Enrich the first CVE ID we can find — NVD + Rapid7
				for _, cveID := range vuln.CVEIDs() {
					enriched, err := s.enrichClient.EnrichCVE(cveID)
					if err == nil {
						finding.Enriched = enriched
					}
					break // enrich the first CVE ID only to avoid rate limits
				}

				mu.Lock()
				findings = append(findings, finding)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return findings, nil
}

// isIgnored returns true if the vulnerability's ID or any of its aliases
// appear in the user's configured ignore list.
func (s *Scanner) isIgnored(vuln OSVVuln) bool {
	all := append([]string{vuln.ID}, vuln.Aliases...)
	for _, ignored := range s.cfg.IgnoreCVEs {
		for _, id := range all {
			if id == ignored {
				return true
			}
		}
	}
	return false
}

// severityOrder maps severity labels to numeric weights for comparison.
var severityOrder = map[string]int{
	"UNKNOWN":  0,
	"LOW":      1,
	"MEDIUM":   2,
	"HIGH":     3,
	"CRITICAL": 4,
}

// meetsMinSeverity returns true if the given severity is at or above the
// configured minimum severity threshold.
func (s *Scanner) meetsMinSeverity(sev string) bool {
	return severityOrder[sev] >= severityOrder[s.cfg.MinSeverity]
}
