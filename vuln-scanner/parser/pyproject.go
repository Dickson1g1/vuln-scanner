package parser

import (
	"fmt"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

// pyproject is the minimal structure we need from pyproject.toml.
// We only decode the sections relevant to dependencies —
// all other keys (build-system, tool.*, etc.) are ignored.
type pyproject struct {
	Project struct {
		// PEP 621 style: [project] dependencies = ["flask==2.3.0"]
		Dependencies []string `toml:"dependencies"`
	} `toml:"project"`
	Tool struct {
		Poetry struct {
			// Poetry style: [tool.poetry.dependencies] flask = "^2.3.0"
			Dependencies map[string]interface{} `toml:"dependencies"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

// ParsePyproject extracts dependencies from pyproject.toml.
// Supports both PEP 621 ([project].dependencies) and Poetry format.
func ParsePyproject(filepath string) ([]Dependency, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}

	var p pyproject
	if _, err := toml.Decode(string(data), &p); err != nil {
		return nil, fmt.Errorf("parsing pyproject.toml: %w", err)
	}

	var deps []Dependency

	// PEP 621: [project] dependencies as a list of PEP 508 strings
	for i, depStr := range p.Project.Dependencies {
		dep, ok := parsePEP508(depStr)
		if !ok {
			continue
		}
		dep.Line       = i + 1 // approximate line (good enough for display)
		dep.SourceFile = filepath
		deps = append(deps, dep)
	}

	// Poetry: [tool.poetry.dependencies] as a map of name → version spec
	for name, spec := range p.Tool.Poetry.Dependencies {
		if name == "python" {
			continue // skip Python itself
		}

		var version string
		switch v := spec.(type) {
		case string:
			// Poetry often uses "^2.3.0" or "~2.3.0" — strip the operator
			version = strings.TrimLeft(v, "^~>===2.28.0". Returns the Dependency and true if it
// contains an exact pin (==) that we can scan against CVE databases.
func parsePEP508(s string) (Dependency, bool) {
	// Strip extras (e.g. "requests[security]" → "requests")
	name := s
	if idx := strings.Index(s, "["); idx != -1 {
		name = s[:idx]
		s    = name + s[strings.Index(s, "]")+1:]
	}

	if strings.Contains(s, "==") {
		parts := strings.SplitN(s, "==", 2)
		// Version may have environment markers after semicolon: "2.3.0 ; python_version>'3.6'"
		version := strings.SplitN(strings.TrimSpace(parts[1]), ";", 2)[0]
		return Dependency{
			Name:       strings.TrimSpace(parts[0]),
			Version:    strings.TrimSpace(version),
			Constraint: "==",
		}, true
	}
	return Dependency{}, false
}
