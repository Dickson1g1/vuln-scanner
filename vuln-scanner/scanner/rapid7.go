package scanner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// ---------------------------------------------------------------------------
// Rapid7 / NVD Enrichment
// ---------------------------------------------------------------------------
//
// We use TWO data sources for enrichment:
//
// 1. NIST NVD (National Vulnerability Database) — free, no key required
//    but rate-limited. Provides CVSS scores, CWE classifications, and
//    CPE applicability data.
//    API docs: https://nvd.nist.gov/developers/vulnerabilities
//
// 2. Rapid7 Vulnerability & Exploit Database — Rapid7 publishes a free
//    public vulnerability DB at https://www.rapid7.com/db/ but their
//    InsightVM API (for programmatic access) requires an API key.
//    We query their /api/3/vulnerabilities endpoint when a key is configured.
//    API docs: https://help.rapid7.com/insightvm/en-us/api/index.html
//
// Both are optional — OSV.dev alone gives you actionable results.
// Rapid7 adds exploit availability data ("this CVE has a public Metasploit
// module") which is valuable for prioritisation.
// ---------------------------------------------------------------------------

const (
	nvdBaseURL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	rapid7BaseURL  = "https://us.api.insight.rapid7.com/vm/v4/integration/vulnerabilities"
)

// EnrichedCVE combines data from NVD and optionally Rapid7.
type EnrichedCVE struct {
	CVEID          string
	Description    string
	CVSSv3Score    float64
	CVSSv3Vector   string
	CVSSv2Score    float64
	Severity       string
	CWEs           []string // e.g. ["CWE-79", "CWE-20"]
	ExploitAvail   bool     // true if Rapid7 reports a known exploit
	MetasploitMod  string   // Metasploit module name if available
	NVDURL         string
	Rapid7URL      string
	PublishedDate  string
	LastModified   string
}

// EnrichmentClient fetches additional CVE details from NVD and Rapid7.
type EnrichmentClient struct {
	NVDAPIKey    string
	Rapid7APIKey string
	http         *http.Client
}

// NewEnrichmentClient creates an EnrichmentClient.
// Both API keys are optional — pass "" to skip that source.
func NewEnrichmentClient(nvdKey, rapid7Key string) *EnrichmentClient {
	return &EnrichmentClient{
		NVDAPIKey:    nvdKey,
		Rapid7APIKey: rapid7Key,
		http: &http.Client{Timeout: 20 * time.Second},
	}
}

// EnrichCVE fetches full CVE details for a CVE ID.
// Tries NVD first; if a Rapid7 key is configured, enriches further.
func (c *EnrichmentClient) EnrichCVE(cveID string) (*EnrichedCVE, error) {
	enriched := &EnrichedCVE{
		CVEID:  cveID,
		NVDURL: "https://nvd.nist.gov/vuln/detail/" + cveID,
	}

	// Step 1: NVD enrichment (always attempted)
	if err := c.fetchNVD(cveID, enriched); err != nil {
		// NVD failure is non-fatal — log and continue with what we have
		fmt.Printf("  [warn] NVD lookup failed for %s: %v\n", cveID, err)
	}

	// Step 2: Rapid7 enrichment (only if API key configured)
	if c.Rapid7APIKey != "" {
		if err := c.fetchRapid7(cveID, enriched); err != nil {
			fmt.Printf("  [warn] Rapid7 lookup failed for %s: %v\n", cveID, err)
		}
	}

	return enriched, nil
}

// ---------------------------------------------------------------------------
// NVD client
// ---------------------------------------------------------------------------

// nvdResponse models the NVD CVE 2.0 API response.
// Full schema: https://nvd.nist.gov/developers/vulnerabilities
type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID          string `json:"id"`
			Published   string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV31 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
						VectorString string  `json:"vectorString"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSMetricV2 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func (c *EnrichmentClient) fetchNVD(cveID string, out *EnrichedCVE) error {
	// Build request URL — NVD expects the CVE ID as a query parameter
	params := url.Values{"cveId": {cveID}}
	reqURL := nvdBaseURL + "?" + params.Encode()

	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		return err
	}

	// NVD API key raises rate limit from 5 to 50 requests per 30 seconds.
	// Without the key, add a short sleep between requests (see scanner.go).
	if c.NVDAPIKey != "" {
		req.Header.Set("apiKey", c.NVDAPIKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil // CVE not in NVD — not an error
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("NVD returned HTTP %d", resp.StatusCode)
	}

	var nvd nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&nvd); err != nil {
		return err
	}

	if len(nvd.Vulnerabilities) == 0 {
		return nil
	}

	cve := nvd.Vulnerabilities[0].CVE
	out.PublishedDate = cve.Published
	out.LastModified  = cve.LastModified

	// Extract English description
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			out.Description = d.Value
			break
		}
	}

	// CVSS v3 (preferred)
	if len(cve.Metrics.CVSSMetricV31) > 0 {
		m := cve.Metrics.CVSSMetricV31[0].CVSSData
		out.CVSSv3Score  = m.BaseScore
		out.CVSSv3Vector = m.VectorString
		out.Severity     = m.BaseSeverity
	}

	// CVSS v2 (fallback)
	if len(cve.Metrics.CVSSMetricV2) > 0 {
		out.CVSSv2Score = cve.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
	}

	// CWE classifications
	for _, w := range cve.Weaknesses {
		for _, d := range w.Description {
			if len(d.Value) > 3 && d.Value[:3] == "CWE" {
				out.CWEs = append(out.CWEs, d.Value)
			}
		}
	}

	return nil
}

// ---------------------------------------------------------------------------
// Rapid7 client
// ---------------------------------------------------------------------------
// Rapid7 InsightVM API: https://help.rapid7.com/insightvm/en-us/api/index.html
// The /vm/v4/integration/vulnerabilities endpoint returns vulnerability
// details including exploit availability and associated Metasploit modules.

type rapid7VulnResponse struct {
	Data []struct {
		ID          string `json:"id"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity_score"`
		ExploitCnt  int    `json:"exploit_count"`
		Exploits    []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"exploits"`
	} `json:"data"`
}

func (c *EnrichmentClient) fetchRapid7(cveID string, out *EnrichedCVE) error {
	// Rapid7 searches by CVE ID — the query parameter is "cve_id"
	params := url.Values{"cve_id": {cveID}}
	reqURL := rapid7BaseURL + "?" + params.Encode()

	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		return err
	}

	// Rapid7 InsightVM API uses X-Api-Key header authentication
	req.Header.Set("X-Api-Key", c.Rapid7APIKey)
	req.Header.Set("Accept",    "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("Rapid7 API key invalid or expired")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Rapid7 returned HTTP %d", resp.StatusCode)
	}

	var r7 rapid7VulnResponse
	if err := json.NewDecoder(resp.Body).Decode(&r7); err != nil {
		return err
	}

	for _, vuln := range r7.Data {
		if vuln.ExploitCnt > 0 {
			out.ExploitAvail = true
			// Record the first Metasploit module if available
			for _, e := range vuln.Exploits {
				if e.Source == "metasploit" && out.MetasploitMod == "" {
					out.MetasploitMod = e.Name
				}
			}
		}
		// Rapid7 vulnerability detail URL
		out.Rapid7URL = "https://www.rapid7.com/db/vulnerabilities/" + cveID
		break
	}

	return nil
}
