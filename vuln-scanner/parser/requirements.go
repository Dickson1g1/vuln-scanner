package parser

import (
	"bufio"
	"os"
	"strings"
)

// Dependency represents a single pinned Python package.
// Line is stored so the updater can find and replace it precisely.
type Dependency struct {
	Name       string // package name as it appears in the file (case-preserved)
	Version    string // pinned version string (e.g. "2.28.0")
	Constraint string // original constraint operator ("==", ">=", etc.)
	Line       int    // 1-based line number in the source file (for updater)
	SourceFile string // path to the file this came from
}

// ParseRequirements reads a requirements.txt file and extracts all pinned
// dependencies. Only exact pins (==) are returned as scannable entries —
// unpinned or range-constrained packages are skipped with a warning.
//
// Lines handled:
//   flask==2.3.0         → parsed
//   flask>=2.0            → skipped (no exact version to scan)
//   # comment             → skipped
//   -r other.txt          → skipped (recursive includes not followed)
//   flask==2.3.0 # note  → parsed (inline comment stripped)
func ParseRequirements(filepath string) ([]Dependency, error) {
	f, err := os.Open(filepath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var deps []Dependency
	lineNum := 0

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip blank lines, comments, and pip options (-r, -c, --index-url...)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}

		// Strip inline comments (e.g. "flask==2.3.0  # security patch")
		if idx := strings.Index(line, " #"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}

		// We only scan exact pins — fuzzy ranges don't give us a version to check
		if strings.Contains(line, "==") {
			parts := strings.SplitN(line, "==", 2)
			deps = append(deps, Dependency{
				Name:       strings.TrimSpace(parts[0]),
				Version:    strings.TrimSpace(parts[1]),
				Constraint: "==",
				Line:       lineNum,
				SourceFile: filepath,
			})
		}
	}

	return deps, scanner.Err()
}
