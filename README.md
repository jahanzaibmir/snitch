# Snitch

Snitch is a secret detection tool that scans GitHub repositories and codebases for accidentally committed API keys, passwords, tokens, and private keys.
It runs 30 plus detection patterns with entropy analysis across every file and every git commit, then gives you a clean report showing exactly where each secret is, how serious it is. Built for developers who want to catch credential leaks before they become a real problem.

---


## What it detects

| Category       | Examples                              |
|----------------|---------------------------------------|
| Cloud          | AWS keys, GCP service accounts, Azure |
| Source Control | GitHub PAT, GitLab tokens             |
| Payment        | Stripe, PayPal, Braintree             |
| Communication  | Twilio, SendGrid, Mailgun, Slack      |
| Auth           | JWT tokens, OAuth client secrets      |
| Database       | PostgreSQL, MySQL, MongoDB URLs       |
| Cryptography   | RSA, EC, SSH, PGP private keys        |
| AI Services    | OpenAI, Anthropic, HuggingFace        |

---


## Severity Levels

| Level    | Meaning                                         |
|----------|-------------------------------------------------|
| CRITICAL | Immediate risk —> rotate/revoke now              |
| HIGH     | Significant exposure —> rotate soon              |
| MEDIUM   | Possible secret — >review and rotate if real     |
| LOW      | Low-confidence match —> manual review needed     |

---

## How it works

1. **Pattern matching** — 30+ regex patterns targeting known secret formats
2. **Entropy analysis** — Shannon entropy filters out placeholder/test values
3. **False positive reduction** — skips `node_modules`, example files, binary files, test fixtures
4. **Git history scan** — walks commit diffs to catch secrets removed from current files
5. **Severity scoring** — entropy + pattern type + context (commented, git history) determines final severity

---

## Running it

```bash
pip install -r requirements.txt
uvicorn api.main:app --reload
```

Then open http://localhost:8000.

---

## Command line

The same engine runs from the terminal, with no server involved.

```bash
python cli.py scan .                      # scan the current directory
python cli.py scan . --git-history        # also walk commit history
python cli.py scan . --format sarif -o snitch.sarif
python cli.py patterns                    # list every detection pattern
```

| Flag | What it does |
|------|--------------|
| `--format` | `text`, `json`, `sarif`, `md`, `csv` |
| `--output` / `-o` | Write to a file instead of stdout |
| `--fail-on LEVEL` | Exit non-zero at `critical`, `high`, `medium` or `low` |
| `--git-history` | Also scan commit diffs for removed secrets |
| `--all` | List every finding, not just the first 40 |
| `--quiet` / `-q` | Suppress progress output |

Exit codes: `0` clean or below the threshold, `1` findings at or above `--fail-on`, `2` the scan could not run. That makes it usable as a CI gate:

```yaml
- name: Scan for secrets
  run: python cli.py scan . --fail-on high --quiet
```

---

## API

| Endpoint | Purpose |
|----------|---------|
| `POST /api/scan/url` | Start a scan from a repository URL |
| `POST /api/scan/upload` | Start a scan from an uploaded file or ZIP |
| `GET /api/status/{id}` | Live progress for a running scan |
| `GET /api/report/{id}` | The finished report as JSON |
| `GET /api/report/{id}/download/{json\|csv\|md\|sarif}` | Export in a given format |
| `GET /api/patterns` | The detection catalogue |
| `GET /api/reports` | Reports still stored on disk |
| `GET /api/health` | Health and capability check |

SARIF output uploads directly to GitHub code scanning.

---

## How to contribute
Contributions are welcome! Fork the repository, create a branch, make your changes, and open a Pull Request.
