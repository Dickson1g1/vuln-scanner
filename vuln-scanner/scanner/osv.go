package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// OSV.dev API documentation: https://google.github.io/osv.dev/api/
// The /v1/query endpoint accepts a package name + version and returns
// all known vulnerabilities that affect that version.

// osvQueryRequest is the JSON body we POST to OSV.dev.
type osvQueryRequest struct {
	// Package identifies the package ecosystem and name.
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"` // "PyPI" for Python packages
	} `json:"package"`
	// Version is the exact version string to check.
	Version string `json:"version"`
}

// OSVVuln represents a single vulnerability returned by OSV.dev.
type OSVVuln struct {
	ID       string   `json:"id"`       // e.g. "GHSA-..." or "CVE-2023-..."
	Aliases  []string `json:"aliases"`  // alternative IDs (CVE IDs often here)
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Modified string   `json:"modified"` // ISO 8601 last-modified date
	Severity []struct {
		Type  string `json:"type"`  // "CVSS_V3" or "CVSS_V2"
		Score string `json:"score"` // e.g. "CVSS:3.1/AV:N/AC:L/..."
	} `json:"severity"`
	Affected []struct {
		Ranges []struct {
			Type   string `json:"type"` // "ECOSYSTEM" for package ranges
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

// osvQueryResponse is the JSON response from OSV.dev.
type osvQueryResponse struct {
	Vulns []OSVVuln `json:"vulns"`
}

// OSVClient queries the OSV.dev API for vulnerabilities.
type OSVClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewOSVClient creates an OSVClient with a sensible timeout.
func NewOSVClient(baseURL string) *OSVClient {
	return &OSVClient{
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			// 15 second timeout prevents hanging on slow responses.
			// This is per-request; the parallel runner adds its own deadline.
			Timeout: 15 * time.Second,
		},
	}
}

// QueryPackage checks a specific package@version against OSV.dev.
// Returns a slice of vulnerabilities (empty if none found).
func (c *OSVClient) QueryPackage(name, version string) ([]OSVVuln, error) {
	// Build the request body
	var req osvQueryRequest
	req.Package.Name      = name
	req.Package.Ecosystem = "PyPI"
	req.Version           = version

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshalling OSV request: %w", err)
	}

	// POST to OSV.dev query endpoint
	resp, err := c.HTTPClient.Post(
		c.BaseURL+"/query",
		"application/json",
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("OSV query for %s@%s: %w", name, version, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV API returned HTTP %d for %s@%s",
			resp.StatusCode, name, version)
	}

	var result osvQueryResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding OSV response: %w", err)
	}

	return result.Vulns, nil
}

// CVEIDs extracts CVE identifiers from an OSVVuln.
// OSV uses its own IDs (GHSA-..., PYSEC-...) but also lists CVE aliases.
// This returns all CVE-* strings from both the ID and Aliases fields.
func (v *OSVVuln) CVEIDs() []string {
	var cves []string
	all := append([]string{v.ID}, v.Aliases...)
	for _, id := range all {
		if len(id) > 4 && id[:4] == "CVE-" {
			cves = append(cves, id)
		}
	}
	return cves
}

// SeverityLabel returns a human-readable severity label parsed from the
// CVSS score string. Falls back to "UNKNOWN" if no severity data is present.
func (v *OSVVuln) SeverityLabel() string {
	for _, s := range v.Severity {
		if s.Type == "CVSS_V3" {
			// CVSS v3 base score ranges:
			// 0.0 = None, 0.1-3.9 = Low, 4.0-6.9 = Medium,
			// 7.0-8.9 = High, 9.0-10.0 = Critical
			score := parseCVSSBaseScore(s.Score)
			switch {
			case score >= 9.0: return "CRITICAL"
			case score >= 7.0: return "HIGH"
			case score >= 4.0: return "MEDIUM"
			case score > 0:    return "LOW"
			}
		}
	}
	return "UNKNOWN"
}

// parseCVSSBaseScore extracts the numeric base score from a CVSS vector string.
// CVSS:3.1/AV:N/AC:L/... — the numeric score is NOT in the vector string.
// OSV sometimes puts the raw score in the Score field instead of a vector.
func parseCVSSBaseScore(score string) float64 {
	var f float64
	fmt.Sscanf(score, "%f", &f)
	return f
}
