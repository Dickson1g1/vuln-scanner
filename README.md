```
 ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗
 ██║   ██║██║   ██║██║     ████╗  ██║
 ██║   ██║██║   ██║██║     ██╔██╗ ██║
 ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║
  ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║
   ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝

 ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ 
 ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
 ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
 ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
 ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
 ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝

   osv.dev · nvd · rapid7 · cve scanning · dependency updates
```

# vuln-scanner

> Check your Python dependencies against CVE databases and update them
> to their latest stable versions — in one fast Go binary.
> OSV.dev + NVD + Rapid7 enrichment, parallel queries, ETag caching,
> comment-preserving file rewrites, and CI-ready exit codes.

---

## What it does

`vuln-scanner` reads your `requirements.txt` or `pyproject.toml`,
queries every pinned dependency against OSV.dev, enriches findings with
CVSS scores and exploit availability data from NVD and Rapid7, and
prints a prioritised report. A second command updates all dependencies
to their latest stable versions without touching your comments or
formatting.

```
$ ./vuln-scanner scan

Scanning 24 dependencies against OSV.dev + NVD...

CRITICAL  flask@0.12.0
  ID:       GHSA-562c-5r94-xh97
  CVEs:     CVE-2023-30861
  Summary:  Possible disclosure of permanent session cookie
  CVSS v3:  7.5 (HIGH)
  CWEs:     CWE-539
  Fixed in: 2.3.2
  NVD:      https://nvd.nist.gov/vuln/detail/CVE-2023-30861

HIGH  requests@2.20.0
  ID:       GHSA-j8r2-6x86-q33q
  CVEs:     CVE-2023-32681
  Summary:  Unintended leak of Proxy-Authorization header
  CVSS v3:  6.1 (MEDIUM)
  Fixed in: 2.31.0

✔ 22 dependencies have no known vulnerabilities.
```

---

## Features

- **OSV.dev CVE scanning** — queries Google's open vulnerability database
  for every pinned dependency; covers PyPI, GitHub Advisory, and NVD sources
- **NVD enrichment** — fetches CVSS v3/v2 scores, CWE classifications,
  published dates, and full descriptions from the National Vulnerability Database
- **Rapid7 enrichment** — adds exploit availability and Metasploit module
  data when an InsightVM API key is configured; flags exploitable CVEs clearly
- **Parallel queries** — configurable concurrency with a semaphore channel;
  scans 100 packages in seconds rather than minutes
- **Dependency updater** — fetches latest stable versions from PyPI with
  ETag-based conditional GET caching; rewrites files atomically
- **Comment-preserving rewrites** — updates only the version string; inline
  comments, blank lines, and formatting are untouched
- **PEP 440 version parsing** — automatic pre-release filtering; supports
  `==` pins in both `requirements.txt` and `pyproject.toml` (PEP 621 + Poetry)
- **Configurable via `.angela.toml`** or `[tool.angela]` in `pyproject.toml` —
  ignore list, severity threshold, cache directory, API keys
- **JSON output** — `--json` flag for pipeline integration
- **CI-friendly exit codes** — exits `1` on HIGH/CRITICAL findings; use as
  a build gate in GitHub Actions, GitLab CI, or Jenkins

---

## Requirements

- Go 1.21+
- Internet access (OSV.dev, NVD, PyPI APIs)
- Optional: NVD API key (free) — raises rate limit from 5 to 50 req/30s
- Optional: Rapid7 InsightVM API key — adds exploit availability data

---

## Installation

```bash
git clone https://github.com/Dickson1g1/vuln-scanner.git
cd vuln-scanner
go mod tidy
go build -o vuln-scanner .
```

Or install directly with Go:

```bash
go install github.com/Dickson1g1/vuln-scanner@latest
```

---

## Usage

```bash
# Scan current directory (auto-detects requirements.txt or pyproject.toml)
./vuln-scanner scan

# Scan a specific file
./vuln-scanner scan --file requirements.txt

# Only show HIGH and CRITICAL findings
./vuln-scanner scan --min-severity HIGH

# JSON output for scripting
./vuln-scanner scan --json | jq '.[] | {package:.Package.Name, cve:.OSVVuln.ID}'

# Check for available updates (dry run — no files modified)
./vuln-scanner update --dry-run

# Apply all updates
./vuln-scanner update

# Update a specific file
./vuln-scanner update --file requirements-dev.txt
```

---

## Configuration

Create `.angela.toml` in your project root, or add `[tool.angela]` to
your `pyproject.toml`:

```toml
# .angela.toml

osv_endpoint       = "https://api.osv.dev/v1"

# Free key from https://nvd.nist.gov/developers/request-an-api-key
nvd_api_key        = "YOUR_NVD_KEY"

# Rapid7 InsightVM API key (paid — adds exploit availability data)
# https://www.rapid7.com/products/insightvm/
rapid7_api_key     = ""

concurrent_queries = 10
cache_dir          = ".vuln-cache"
min_severity       = "LOW"
include_pre_release = false

# CVEs to suppress (accepted risk or false positives)
ignore_cves = [
  "CVE-2023-99999",
]
```

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Scan complete — no HIGH or CRITICAL findings |
| `1`  | One or more HIGH or CRITICAL CVEs found (use as CI gate) |
| `2`  | Fatal error — file not found, network failure, etc. |

---

## Data sources

| Source | What it provides | Cost |
|--------|-----------------|------|
| [OSV.dev](https://osv.dev) | CVE IDs, affected version ranges, summaries | Free, no key |
| [NVD](https://nvd.nist.gov) | CVSS scores, CWE classifications, descriptions | Free, key optional |
| [Rapid7 InsightVM](https://www.rapid7.com/db/) | Exploit availability, Metasploit modules | Paid API key |
| [PyPI JSON API](https://pypi.org/pypi/{pkg}/json) | Latest stable version per package | Free, no key |

---

## Project structure

```
vuln-scanner/
├── go.mod
├── go.sum
├── main.go                  # CLI entry point and flag parsing
├── config/
│   └── config.go            # .angela.toml / pyproject.toml config loader
├── parser/
│   ├── requirements.go      # requirements.txt parser
│   └── pyproject.go         # pyproject.toml PEP 621 + Poetry parser
├── scanner/
│   ├── osv.go               # OSV.dev HTTP client
│   ├── rapid7.go            # NVD + Rapid7 enrichment client
│   └── scanner.go           # parallel scan orchestrator (semaphore pattern)
├── updater/
│   ├── pypi.go              # PyPI latest-version client with ETag caching
│   └── updater.go           # comment-preserving atomic file updater
└── report/
    └── report.go            # ANSI terminal + JSON report renderer
```

---

## Running tests

```bash
# Unit tests (no network required)
go test ./...

# With race detector
go test -race ./...

# With coverage report
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Integration tests (requires internet — hits real OSV.dev API)
go test -v -tags integration ./scanner/
```

---

## Use in CI (GitHub Actions example)

```yaml
- name: Scan for vulnerabilities
  run: |
    go build -o vuln-scanner .
    ./vuln-scanner scan --min-severity HIGH
  # Step fails (exit 1) if any HIGH or CRITICAL CVEs are found
```

---

## Concepts covered

- Go module system and `go.mod` / `go.sum`
- HTTP client with timeout configuration (`net/http`)
- JSON encoding/decoding (`encoding/json`)
- Concurrency with goroutines, `sync.WaitGroup`, and semaphore channels
- Table-driven tests and `httptest.NewServer` for mock HTTP servers
- Build tags (`//go:build integration`) for optional test categories
- Atomic file writes (tmp → fsync → rename pattern)
- ETag-based HTTP caching (`If-None-Match` / `304 Not Modified`)
- TOML config parsing with `github.com/BurntSushi/toml`

---

## License

MIT — do whatever you want, attribution appreciated.
