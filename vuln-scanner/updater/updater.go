package updater

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/YOUR_USERNAME/vuln-scanner/config"
	"github.com/YOUR_USERNAME/vuln-scanner/parser"
)

// UpdateResult records what happened to a single dependency during an update.
type UpdateResult struct {
	Name       string
	OldVersion string
	NewVersion string
	Updated    bool   // false if already at latest or newer not found
	Error      error
}

// Updater fetches latest versions from PyPI and rewrites dependency files.
type Updater struct {
	pypi *PyPIClient
	cfg  *config.Config
}

// New creates an Updater.
func New(cfg *config.Config) *Updater {
	return &Updater{
		pypi: NewPyPIClient(cfg.CacheDir),
		cfg:  cfg,
	}
}

// Update checks all deps for newer versions and rewrites their source files.
// Uses a semaphore to limit concurrent PyPI requests (same pattern as scanner).
func (u *Updater) Update(deps []parser.Dependency, dryRun bool) ([]UpdateResult, error) {
	sem := make(chan struct{}, u.cfg.ConcurrentQueries)
	var (
		mu      sync.Mutex
		results []UpdateResult
		wg      sync.WaitGroup
	)

	for _, dep := range deps {
		dep := dep
		wg.Add(1)
		sem <- struct{}{}

		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			latest, err := u.pypi.LatestVersion(dep.Name, u.cfg.IncludePreRelease)
			result := UpdateResult{
				Name:       dep.Name,
				OldVersion: dep.Version,
				NewVersion: latest,
			}

			if err != nil {
				result.Error = err
			} else if latest != "" && compareVersions(latest, dep.Version) > 0 {
				result.Updated = true
				if !dryRun && dep.SourceFile != "" {
					// Rewrite the file with the new version
					if err := rewriteLine(dep, latest); err != nil {
						result.Error = fmt.Errorf("rewriting %s: %w", dep.SourceFile, err)
						result.Updated = false
					}
				}
			}

			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}()
	}

	wg.Wait()
	return results, nil
}

// rewriteLine replaces the version string for one dependency in its source file.
//
// Strategy: read all lines into memory, replace the exact line where the
// dependency appears, then write the entire file back atomically.
//
// We match by the dependency name rather than the line number because line
// numbers shift if the file was edited between parsing and updating.
// We preserve ALL other content including comments, blank lines, and spacing —
// only the version number string changes.
func rewriteLine(dep parser.Dependency, newVersion string) error {
	// Read entire file
	f, err := os.Open(dep.SourceFile)
	if err != nil {
		return err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	f.Close()

	// Find and replace the version on the matching line.
	// We search for "name==oldVersion" (case-insensitive on name) and
	// replace only the version part to preserve inline comments and spacing.
	modified := false
	searchStr := strings.ToLower(dep.Name) + "==" + dep.Version

	for i, line := range lines {
		if strings.ToLower(line) == searchStr ||
		   strings.HasPrefix(strings.ToLower(line), searchStr+" ") ||
		   strings.HasPrefix(strings.ToLower(line), searchStr+"\t") ||
		   strings.HasPrefix(strings.ToLower(line), searchStr+"#") {
			// Preserve original casing of the package name
			oldStr := dep.Name + "==" + dep.Version
			newStr := dep.Name + "==" + newVersion
			lines[i] = strings.Replace(line, oldStr, newStr, 1)
			modified = true
			break
		}
	}

	if !modified {
		return fmt.Errorf("could not find %s==%s in %s",
			dep.Name, dep.Version, dep.SourceFile)
	}

	// Write back atomically: write to temp file, then rename.
	// This prevents a partial write from corrupting the requirements file.
	tmpPath := dep.SourceFile + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	writer := bufio.NewWriter(out)
	for _, line := range lines {
		fmt.Fprintln(writer, line)
	}
	if err := writer.Flush(); err != nil {
		out.Close()
		os.Remove(tmpPath)
		return err
	}
	out.Close()

	// Atomic rename — replaces original file in one syscall
	return os.Rename(tmpPath, dep.SourceFile)
}
