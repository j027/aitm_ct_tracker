## CertSnipe

Monitors certificate transparency logs for AitM phishing infrastructure. Tracks both the well-known Duo-SSO-hijacking pattern (evilginx-style `api-<duoid>.` subdomains) and keyword-based identification for organizations that may not use Duo, or may only use it for some users. Uses a local [`certstream-server-go`](https://github.com/d-Rickyy-b/certstream-server-go) instance (via Docker) as the CT data source.

| File | Purpose |
|------|---------|
| `targets.json` | Targeted organizations (Duo ID or keyword → name + email). Must be manually populated. |
| `.env.example` | Template for required environment variables. Copy to `.env` before running. |
| `email_template.example.txt` | Example standard email template. Copy to `email_template.txt` to customize. |
| `discord_email_template.example.txt` | Optional example template for Discord email links. Copy to `discord_email_template.txt` to customize. |
| `known_domains.txt` | Known attacker domains, so new certs on these are flagged high-confidence. |
| `expired_domains.txt` | Expired/unregistered attacker domains. Watcher silently skips these. Managed by `expiry_checker.py`. |
| `known_ips.txt` | Known attacker IPs, so low-confidence matches resolving here are upgraded. |
| `watched_org_ids.txt` | Optional. Target IDs (Duo IDs or keyword target IDs, one per line) whose alerts are also sent to `DISCORD_WEBHOOK_WATCHED` and used by `SMTP_ONLY_WATCHED`. |
| `early_warning_profiles.json` | Optional. Nameserver-pair profiles for early-warning candidate checks. Hot-reloaded. |
| `noise_words.txt` | Common `api-<id>` words to ignore, plus explicit trailing-digit patterns. Hot-reloaded. |

`targets.json` supports three entry formats:

**Duo target** (original format — entries with no `"type"` field):
```json
{
  "<duo id>": {
    "name": "<university name>",
    "email": "<university email>"
  }
}
```

**Keyword target** (for organizations that may not use Duo, or may only use it for some users):
```json
{
  "<keyword id>": {
    "type": "keyword",
    "name": "<university name>",
    "email": "<university email>",
    "keywords": ["<keyword1>", "<keyword2>"],
    "exclude_domains": ["example.edu"]
  }
}
```

**Duo + keyword target** (an organization that uses Duo, for when attackers forget to proxy the Duo API hostname):
```json
{
  "<duo id>": {
    "name": "<university name>",
    "email": "<university email>",
    "keywords": ["<keyword1>", "<keyword2>"],
    "exclude_domains": ["example.edu"]
  }
}
```
- Same as a Duo target but with an optional `"keywords"` list — the watcher matches on either the Duo ID or the keywords.

- `type` must be `"keyword"` (Duo entries don't need this field — backwards compatible).
- `keywords` is a list of strings to match as substrings within subdomain parts (case-insensitive). If omitted, the JSON key itself is used as the keyword.
- `exclude_domains` is an optional list of domain suffixes whose keyword matches should be ignored. It only affects keyword matching; Duo ID/pattern detection and known-attacker detection are unaffected. `example.edu` matches `example.edu` and `*.example.edu`, but not `notexample.edu` or `example.edu.evil.com`.
- If a certificate matches multiple Duo or keyword targets, one alert is emitted containing all matches. Each distinct recipient receives one email covering their own matches; targets sharing an email address are combined into one email.

## Watched Organizations

`watched_org_ids.txt` lists organizations whose alerts should also go to the watched destinations. Add one **target identifier** per line. Leading/trailing whitespace is ignored, entries are case-insensitive, and blank lines and lines starting with `#` are ignored.

Each entry is an identifier from `targets.json`:

- **Duo target:** use its JSON key (the Duo ID).
- **Keyword target** (`"type": "keyword"`): use its JSON key (the keyword target ID), not the individual patterns in its `"keywords"` list.
- **Duo + keyword target:** use its Duo ID. A target configured for both Duo and keyword matching is still one organization: watching its Duo ID also covers alerts that match only through its keywords, and watching a keyword target ID for the same organization also covers alerts that match only through Duo.

Watched entries are resolved to an organization identity using the normalized target email from `targets.json`, falling back to the target name when no email is configured; the email itself is not a watched entry. Identifiers for the same organization are interchangeable, including separate keyword targets that share an email address.

Watched matching applies to:

- `DISCORD_WEBHOOK_WATCHED` (and `APPRISE_URLS_WATCHED`, when configured);
- automated emails when `SMTP_ONLY_WATCHED=true`.

Example:

```json
{
  "abcde123": {
    "name": "Example University",
    "email": "security@example.edu",
    "keywords": ["examplelogin"]
  },
  "examplecollege": {
    "type": "keyword",
    "name": "Example College",
    "email": "security@college.example",
    "keywords": ["examplecollege", "examplecollegeauth"]
  }
}
```

```text
# Watching this Duo ID covers alerts for both abcde123 and its keyword matches.
abcde123

# Watching this keyword target ID covers all matches for Example College.
examplecollege
```

## Usage
1. Clone the repository and navigate to the project directory.
2. Create a `.env` file based on the `.env.example` and fill in the required environment variables.
   - `CERTSTREAM_WS_URL` - WebSocket URL of your certstream server. With the included Docker setup on the same machine: `ws://127.0.0.1:8080/`
   - Notification channels (`DISCORD_WEBHOOK`, `APPRISE_URLS`, or email via `EMAIL_ENABLED` + `SMTP_ENABLED`) are all optional and can be used individually (e.g. email-only) or omitted entirely. With none configured, alerts are only written to `alerts.csv` and printed to stdout.
3. ```docker-compose up -d``` to start the certstream server.
4. (Optional) Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
5. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
6. Run the watcher script:
   ```bash
   python watcher.py
   ```

### Without Docker
If you prefer to run certstream-server-go as a standalone binary instead of Docker:
1. Download the release binary from [certstream-server-go releases](https://github.com/d-Rickyy-b/certstream-server-go/releases).
2. Run it with the included config: `./certstream-server-go -config config.yaml`

The `CERTSTREAM_WS_URL` is the same either way: `ws://127.0.0.1:8080/`

## Config and Data Locations

By default, config files and runtime data are read from and written to the
current working directory. To keep them elsewhere, set:

| Variable | Default | Controls |
|----------|---------|----------|
| `CT_CONFIG_DIR` | `.` | Read-only inputs: `targets.json`, `email_template.txt`, optional `discord_email_template.txt`, `known_ips.txt`, `watched_org_ids.txt`, `known_domains.txt`, `expired_domains.txt`, `early_warning_profiles.json` |
| `CT_DATA_DIR` | `.` | Runtime output: `alerts.csv`, `early_warnings.csv`, `attacker_ips.json`, `cdn_ranges_cache.json` |

For example:

```bash
CT_CONFIG_DIR=/etc/certsnipe CT_DATA_DIR=/var/lib/certsnipe python watcher.py
```

`expiry_checker.py` honors the same variables, so it updates the domain lists in
`CT_CONFIG_DIR`.

`noise_words.txt` and `config.yaml` are part of the repository and stay with the
code. `.env` stays in the working directory by default. If `CT_CONFIG_DIR` is set
in the process environment, `$CT_CONFIG_DIR/.env` is also loaded for values not
already set; working-directory values take precedence.

## Early Warning Candidates

`early_warning_profiles.json` configures nameserver pairs used to spot newly
registered domains before they appear in phishing certificates. This feature is
off when the file is absent. Candidate records go to `early_warnings.csv` and
the early-warning destinations below. Promote a candidate by adding it to
`known_domains.txt`.

```json
{
  "example-pair": {
    "nameservers": ["ns1.example.net", "ns2.example.net"],
    "max_age_days": 90,
    "batch_window_seconds": 300,
    "min_batch_size": 2
  }
}
```

`registrars` is optional and contains case-insensitive registrar substrings.
Records are appended to `early_warnings.csv` in `CT_DATA_DIR`. Send early
warnings through dedicated destinations with `DISCORD_WEBHOOK_EARLY` and
`APPRISE_URLS_EARLY`. If neither is set, only the CSV is written. Set
`POSSIBLE_ALERTS=false` to keep only known-IP LIKELY alerts.

## Email Templates

`email_template.txt` controls the body of automated SMTP emails. It is also
the fallback for the pre-filled mailto links embedded in Discord alerts.

1. Copy the standard example and customize:
   ```bash
   cp email_template.example.txt email_template.txt
   ```

2. (Optional) To use a different body for Discord email links, copy the
   Discord example:
   ```bash
   cp discord_email_template.example.txt discord_email_template.txt
   ```

   When this file is present, only the Discord mailto link uses it. If it is
   missing, unreadable, or removed while the watcher is running, Discord links
   fall back to `email_template.txt`. Changes to either file are hot-reloaded.

3. The `{IOCS_LIST}` placeholder is required — it gets replaced at runtime
   with defanged domains and non-CDN IPs. Discord links are trimmed to stay
   within the mailto character limit, so keep the Discord template concise.
   The `{IDENTIFIER}` block is replaced in automated emails and omitted from
   Discord links.

4. (Optional) Set `AUTOMATED_EMAIL_DISCLAIMER` in your `.env` to append a
   footer to every automated SMTP email. A default disclaimer is used if
   not set.

## Expired Domain Checker

Attackers register domains and let them expire after their campaigns. When
expired domains get re-registered by unrelated parties, the watcher may
fire false-positive alerts. Use `expiry_checker.py` to periodically audit
your known domains and move expired or re-registered ones to
`expired_domains.txt` (which the watcher silently skips). Re-registration is
detected by comparing the registry registration date with the earliest date
recorded in `alerts.csv` or `early_warnings.csv`. Normal alerts for a known
domain also add a visible “registered again since it was listed” notice when
its registration date is newer than that record.

```bash
python expiry_checker.py              # check all domains, auto-move expired ones
python expiry_checker.py --dry-run    # preview results without modifying files
```

After running, restart the watcher for the changes to take effect.

If a domain was moved by mistake, move it back from `expired_domains.txt`
to `known_domains.txt` and restart.

## Testing

### Unit tests
```bash
python -m pytest tests/ -v
```

### Integration tests (optional)
These send real alerts to verify delivery. Skipped in CI by default.

```bash
# Set your test webhook/Apprise URLs
export TEST_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
export TEST_APPRISE_URL="discord://webhook_id/webhook_token"

# Run integration tests
python -m pytest tests/test_integration_alerts.py -v
```

Apprise supports 80+ notification services. See [Apprise docs](https://github.com/caronc/apprise#supported-notifications) for URL formats.
