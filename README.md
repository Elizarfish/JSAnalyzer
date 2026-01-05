# JS Analyzer

JavaScript static analysis tool for pentesters and bug bounty hunters. Extract API endpoints, secrets, URLs, emails and sensitive file references from JavaScript files.

## Features

- **Endpoint Detection** - API paths, REST endpoints, OAuth URLs, admin routes
- **Secret Scanning** - AWS keys, Google API, Stripe, GitHub PAT, Slack, JWT, database URIs
- **URL Extraction** - Full URLs including cloud storage (S3, Azure Blob, GCS)
- **Email Detection** - Email addresses in JS code
- **File References** - Sensitive files (.sql, .env, .bak, .key, etc.)
- **Smart Filtering** - Removes noise from XML namespaces, module imports, build artifacts
- **Parallel Fetching** - Fast concurrent URL fetching with configurable concurrency
- **Multiple Formats** - Text, JSON, CSV, plain output

## Installation

```bash
git clone https://github.com/Elizarfish/JSAnalyzer.git
cd JSAnalyzer/cli
```

## Usage

### Basic

```bash
# Analyze local file
python3 jsanalyzer.py app.js

# Analyze multiple files
python3 jsanalyzer.py *.js

# Analyze from URL
python3 jsanalyzer.py -u https://example.com/app.js

# Read from stdin
cat app.js | python3 jsanalyzer.py -
```

### Pentest Pipeline (katana/gau)

```bash
# Pipe from katana
katana -u target.com -jc | python3 jsanalyzer.py --stdin-urls -E -o plain

# Pipe from gau
gau target.com | python3 jsanalyzer.py --stdin-urls -o json -f results.json

# From URL list file
python3 jsanalyzer.py -u js_urls.txt -c 30 -o json
```

### Full Workflow

```bash
# 1. Collect JS URLs with katana
katana -list domains.txt -jc -d 3 -o js_urls.txt

# 2. Analyze all JS files
python3 jsanalyzer.py -u js_urls.txt -c 20 -o json -f findings.json

# 3. Get unique endpoints for fuzzing
python3 jsanalyzer.py -u js_urls.txt -E -o plain | sort -u > endpoints.txt
```

## Options

```
Input:
  files                 JS files to analyze (use - for stdin)
  -u, --url URL         URL to fetch (or file with URLs)
  --stdin-urls          Read URLs from stdin (for katana/gau pipe)

Output:
  -o, --output FORMAT   text, json, csv, plain (default: text)
  -f, --file FILE       Write output to file
  -s, --show-source     Show source for each finding
  -q, --quiet           Quiet mode

Filters:
  -E, --endpoints-only  Only endpoints
  -U, --urls-only       Only URLs
  -S, --secrets-only    Only secrets
  -M, --emails-only     Only emails
  -F, --files-only      Only file references

Performance:
  -c, --concurrency N   Parallel URL fetches (default: 10)
  --timeout SECONDS     Request timeout (default: 30)
```

## Output Examples

### Text (default)
```
[Endpoints] (3)
──────────────────────────────────────────────────
  /api/v1/users
  /oauth2/authorize
  /admin/settings

[Secrets] (1)
──────────────────────────────────────────────────
  eyJhbGciOi...sw5c [JWT]
```

### JSON
```bash
python3 jsanalyzer.py app.js -o json
```

### Plain (for piping)
```bash
python3 jsanalyzer.py app.js -E -o plain | sort -u | httpx -silent
```

## Secret Patterns

| Type | Pattern |
|------|---------|
| AWS Access Key | `AKIA[0-9A-Z]{16}` |
| Google API Key | `AIza[0-9A-Za-z\-_]{35}` |
| Stripe Key | `sk_live_[0-9a-zA-Z]{24,}` |
| GitHub PAT | `ghp_[0-9a-zA-Z]{36}` |
| Slack Token | `xox[baprs]-...` |
| JWT | `eyJ...` |
| OpenAI Key | `sk-[a-zA-Z0-9]{48}` |
| Private Key | `-----BEGIN PRIVATE KEY-----` |
| MongoDB URI | `mongodb://...` |
| PostgreSQL URI | `postgres://...` |

## Programmatic Usage

```python
from cli.engine import JSAnalyzerEngine

engine = JSAnalyzerEngine()
results = engine.analyze(js_content, source="app.js")

print(results["endpoints"])  # [{"value": "/api/v1/users", "source": "app.js"}, ...]
print(results["secrets"])    # [{"value": "...", "type": "JWT", "masked": "..."}, ...]
```

## License

MIT
