"""Configuration and constants for CT Watcher."""

from __future__ import annotations

import os
import re
import ipaddress
from pathlib import Path
from typing import List, Union
from dotenv import load_dotenv

PathInput = Union[str, os.PathLike[str]]


def _parse_bool_env(name: str, default: bool = False) -> bool:
    """Parse common boolean env var values."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_env(name: str, default: int) -> int:
    """Parse integer env var values with fallback."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


# Load environment variables
# The working-directory .env is the normal source. If CT_CONFIG_DIR was set
# in the process environment, also load $CT_CONFIG_DIR/.env for values that
# are not already set.
_PROCESS_CONFIG_DIR = os.environ.get("CT_CONFIG_DIR")
load_dotenv()
CONFIG_DIR = Path(os.environ.get("CT_CONFIG_DIR", ".")).expanduser()
if _PROCESS_CONFIG_DIR:
    load_dotenv(CONFIG_DIR / ".env", override=False)
DATA_DIR = Path(os.environ.get("CT_DATA_DIR", ".")).expanduser()

# Discord webhook URL (optional)
DISCORD_WEBHOOK = os.environ.get("DISCORD_WEBHOOK")

# Optional secondary webhook for watched organizations
DISCORD_WEBHOOK_WATCHED = os.environ.get("DISCORD_WEBHOOK_WATCHED")

# Separate destinations for early-warning leads. Never fall back to the normal channels.
DISCORD_WEBHOOK_EARLY = os.environ.get("DISCORD_WEBHOOK_EARLY")

# Apprise URLs for multi-service notifications (optional — comma-separated)
APPRISE_URLS = os.environ.get("APPRISE_URLS")
APPRISE_URLS_WATCHED = os.environ.get("APPRISE_URLS_WATCHED")
APPRISE_URLS_EARLY = os.environ.get("APPRISE_URLS_EARLY")
POSSIBLE_ALERTS = _parse_bool_env("POSSIBLE_ALERTS", True)

# Master kill-switch for all email functionality (mailto links, SMTP status, automated emails)
EMAIL_ENABLED = _parse_bool_env("EMAIL_ENABLED", True)

# SMTP settings for automated threat-intel emails
SMTP_ENABLED = _parse_bool_env("SMTP_ENABLED", False)
SMTP_ONLY_WATCHED = _parse_bool_env("SMTP_ONLY_WATCHED", False)
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.fastmail.com")
SMTP_PORT = _parse_int_env("SMTP_PORT", 587)
SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM_EMAIL = os.environ.get("SMTP_FROM_EMAIL", "")
SMTP_REPLY_TO = os.environ.get("SMTP_REPLY_TO", "")
SMTP_USE_STARTTLS = _parse_bool_env("SMTP_USE_STARTTLS", True)
SMTP_USE_SSL = _parse_bool_env("SMTP_USE_SSL", False)
SMTP_TIMEOUT_SECONDS = _parse_int_env("SMTP_TIMEOUT_SECONDS", 15)

AUTOMATED_EMAIL_DISCLAIMER = os.environ.get(
    "AUTOMATED_EMAIL_DISCLAIMER",
    "This is an automated message. Please reply if you have questions"
    " or if this appears to be in error.",
)

# Email subject line. {TARGET_NAME} placeholder gets replaced with the
# target organization name at send time.
EMAIL_SUBJECT = os.environ.get(
    "EMAIL_SUBJECT",
    "[Threat Intel] Phishing infrastructure detected targeting {TARGET_NAME}",
)


# Domain pattern matching
# Match api-<ID>. where the ID is 5-8 alphanumeric characters.
# Our confirmed-valid Duo IDs are 8-char hex (e.g., 0123abcd).
# Shorter and non-hex IDs are still matched because attackers fabricate
# and truncate them (e.g., the 7-char prefix of a real 8-char ID).
# The ID must be followed by a dot (its own subdomain) to reduce false positives
# Excludes known cloud/SaaS patterns
DOMAIN_REGEX = re.compile(
    r"^api-[0-9a-zA-Z]{5,8}\."
    r"(?!.*(?:nominal\.io|upsolver\.com|ngrok\.|workers\.dev|pages\.dev|multi\.software|"
    r"huaweiclouds\.|amazonaws\.com|azure\.|googleusercontent\.com|ondigitalocean\.com))",
    re.IGNORECASE,
)

# Regex to extract the ID portion from api-<ID> patterns
API_ID_EXTRACT_REGEX = re.compile(r"^api-([0-9a-zA-Z]{5,8})[\.\-]", re.IGNORECASE)

# Deduplication limit for alerted certificate identities (issuer + serial).
# Alerts are rare (~2/day), so this covers the short precert/final and
# multi-log duplicate arrival window many times over.
ALERTED_CERTIFICATES_LIMIT = 10000

# Maximum certificate age for alerting (2 hours). Some CT logs lag
# behind or re-emit older certificates, which can otherwise alert after
# a restart when the dedup set is empty. Let's Encrypt backdates
# notBefore by ~1 hour; 2 hours gives a safe buffer for that plus CT
# log/indexing lag.
MAX_CERT_AGE_SECONDS = 7200

# File paths
# Config inputs are read from CONFIG_DIR; runtime output goes to DATA_DIR.
# Both default to the working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

TARGETS_FILE = CONFIG_DIR / "targets.json"
EMAIL_TEMPLATE_FILE = CONFIG_DIR / "email_template.txt"
DISCORD_EMAIL_TEMPLATE_FILE = CONFIG_DIR / "discord_email_template.txt"
KNOWN_IPS_FILE = CONFIG_DIR / "known_ips.txt"
WATCHED_ORG_IDS_FILE = CONFIG_DIR / "watched_org_ids.txt"
KNOWN_DOMAINS_FILE = CONFIG_DIR / "known_domains.txt"
EXPIRED_DOMAINS_FILE = CONFIG_DIR / "expired_domains.txt"
EARLY_WARNING_PROFILES_FILE = CONFIG_DIR / "early_warning_profiles.json"

# The noise dictionary is part of the source tree, not deployment config.
NOISE_WORDS_FILE = PROJECT_ROOT / "noise_words.txt"

ATTACKER_IPS_FILE = DATA_DIR / "attacker_ips.json"
ALERTS_CSV_FILE = DATA_DIR / "alerts.csv"
CDN_CACHE_FILE = DATA_DIR / "cdn_ranges_cache.json"
EARLY_WARNINGS_CSV_FILE = DATA_DIR / "early_warnings.csv"


def ensure_dirs() -> None:
    """Validate the config directory and create the data directory."""
    if not CONFIG_DIR.is_dir():
        raise RuntimeError(f"CT_CONFIG_DIR is not a directory: {CONFIG_DIR}")
    DATA_DIR.mkdir(parents=True, exist_ok=True)


# Reconnection settings
INITIAL_RECONNECT_DELAY = 1
MAX_RECONNECT_DELAY = 60

# WebSocket settings
_certstream_ws_url = os.environ.get("CERTSTREAM_WS_URL")
if not _certstream_ws_url:
    raise RuntimeError("CERTSTREAM_WS_URL is not set in the environment or .env file")
CERTSTREAM_WS_URL: str = _certstream_ws_url
WS_PING_INTERVAL = 30
WS_PING_TIMEOUT = 10

# Known CDN/Cloud IP ranges to exclude from IOCs.
# Loaded dynamically from cdn_fetcher at startup.
# See ct_watcher/cdn_fetcher.py for fetching logic.
CDN_NETWORKS: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
