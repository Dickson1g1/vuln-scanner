package updater

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PyPI JSON API: https://pypi.org/pypi/{package}/json
// Returns package metadata including all available versions.
// ETag caching: PyPI sets ETag headers on responses. If we send the
// previously received ETag in an If-None-Match header and nothing has
// changed, PyPI returns 304 Not Modified — saving bandwidth and being
// a good API citizen.

type pypiResponse struct {
	Info struct {
		Name    string `json:"name"`
		Version string `json:"version"` // latest stable version
	} `json:"info"`
	Releases map[string][]struct {
		// We only need yanked status to filter bad releases
		Yanked bool `json:"yanked"`
	} `json:"releases"`
}

// PyPIClient fetches package metadata from PyPI with local ETag caching.
type PyPIClient struct {
	cacheDir   string
	httpClient *http.Client
}

// NewPyPIClient creates a PyPIClient that stores ETags in cacheDir.
func NewPyPIClient(cacheDir string) *PyPIClient {
	os.MkdirAll(cacheDir, 0755) // create cache directory if needed
	return &PyPIClient{
		cacheDir: cacheDir,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// LatestVersion returns the latest non-pre-release, non-yanked version
// of a PyPI package. Returns "" if none found.
func (c *PyPIClient) LatestVersion(pkg string, includePreRelease bool) (string, error) {
	apiURL := fmt.Sprintf("https://pypi.org/pypi/%s/json", pkg)

	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return "", err
	}

	// Load cached ETag for this package — enables conditional GET
	etag := c.loadETag(pkg)
	if etag != "" {
		// If-None-Match: if the package hasn't changed, server returns 304
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("PyPI request for %s: %w", pkg, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		// 304: nothing changed since last check — load from disk cache
		return c.loadCachedVersion(pkg), nil
	}

	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("package %q not found on PyPI", pkg)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("PyPI returned HTTP %d for %s", resp.StatusCode, pkg)
	}

	// Save the new ETag for next request
	if newETag := resp.Header.Get("ETag"); newETag != "" {
		c.saveETag(pkg, newETag)
	}

	var data pypiResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", err
	}

	// Find the best version from available releases
	latest := findLatestVersion(data, includePreRelease)
	c.saveCachedVersion(pkg, latest)
	return latest, nil
}

// findLatestVersion scans all available releases and returns the highest
// stable (non-pre-release, non-yanked) version.
//
// PEP 440 pre-release identifiers: a (alpha), b (beta), rc (release candidate)
// We detect them by checking for these substrings in the version string.
// A proper implementation would use the golang.org/x/mod/semver package,
// but simple string matching covers 99% of real PyPI packages.
func findLatestVersion(data pypiResponse, includePreRelease bool) string {
	best := ""
	for version, files := range data.Releases {
		// Skip yanked releases (packages the author retracted)
		if len(files) > 0 && files[0].Yanked {
			continue
		}
		// Skip pre-releases unless explicitly requested
		if !includePreRelease && isPreRelease(version) {
			continue
		}
		if best == "" || compareVersions(version, best) > 0 {
			best = version
		}
	}
	return best
}

// isPreRelease returns true if the version string contains pre-release markers.
func isPreRelease(v string) bool {
	lower := strings.ToLower(v)
	for _, marker := range []string{"a", "b", "rc", "alpha", "beta", "dev", "post"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// compareVersions compares two PEP 440 version strings.
// Returns positive if a > b, negative if a < b, 0 if equal.
// Simple segment-by-segment numeric comparison — handles most cases.
func compareVersions(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")

	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}

	for i := 0; i < maxLen; i++ {
		aNum, bNum := 0, 0
		if i < len(aParts) { fmt.Sscanf(aParts[i], "%d", &aNum) }
		if i < len(bParts) { fmt.Sscanf(bParts[i], "%d", &bNum) }
		if aNum != bNum {
			return aNum - bNum
		}
	}
	return 0
}

// ETag cache helpers — store one file per package in cacheDir
func (c *PyPIClient) etagPath(pkg string) string {
	return filepath.Join(c.cacheDir, pkg+".etag")
}
func (c *PyPIClient) versionCachePath(pkg string) string {
	return filepath.Join(c.cacheDir, pkg+".ver")
}
func (c *PyPIClient) loadETag(pkg string) string {
	data, _ := os.ReadFile(c.etagPath(pkg))
	return strings.TrimSpace(string(data))
}
func (c *PyPIClient) saveETag(pkg, etag string) {
	os.WriteFile(c.etagPath(pkg), []byte(etag), 0644)
}
func (c *PyPIClient) loadCachedVersion(pkg string) string {
	data, _ := os.ReadFile(c.versionCachePath(pkg))
	return strings.TrimSpace(string(data))
}
func (c *PyPIClient) saveCachedVersion(pkg, version string) {
	os.WriteFile(c.versionCachePath(pkg), []byte(version), 0644)
}
