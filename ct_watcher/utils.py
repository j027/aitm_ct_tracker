"""Utility functions for CT Watcher."""

from __future__ import annotations

import re
import time
from datetime import date
from typing import Any, Dict, Iterable, List, Set

from publicsuffixlist import PublicSuffixList

from .config import (
    DOMAIN_REGEX,
    EMAIL_ENABLED,
    SMTP_ENABLED,
    SMTP_FROM_EMAIL,
    SMTP_HOST,
    SMTP_PORT,
)
from .models import (
    CAMPAIGN_SUBDOMAIN_METHOD,
    DuoCheckResult,
    FuzzyAttribution,
    NoiseDictionary,
)


def defang_domain(domain: str) -> str:
    """Defang a domain by replacing dots with [.]"""
    return domain.replace(".", "[.]")


def normalize_serial(serial: str) -> str:
    """Normalize a certificate serial for identity comparisons."""
    return serial.replace(":", "").strip().upper()


def extract_target_id(domain: str) -> str | None:
    """Extract the ID from a domain matching our pattern.

    Returns the ID (5-8 char alphanumeric) or None if not found.
    """
    match = re.match(r"^api-([0-9a-zA-Z]{5,8})[\.\-]", domain, re.IGNORECASE)
    if match:
        return match.group(1).lower()
    return None


def is_common_word_id(api_id: str | None, noise: NoiseDictionary) -> bool:
    """Return True if the API ID is a known common-word false positive.

    Exact dictionary entries are checked first, then explicit ``word#``
    digit patterns. IDs containing digits that are not explicitly listed
    are left alone because attackers mangle real Duo IDs.
    """
    if not api_id:
        return False

    candidate = api_id.lower()
    if candidate in noise.words:
        return True
    return any(pattern.fullmatch(candidate) for pattern in noise.patterns)


def is_date_like_id(api_id: str | None) -> bool:
    """Return True if the API ID is an 8-digit YYYYMMDD calendar date.

    Restricts years to 2000-2099 to limit accidental matches against
    numeric Duo IDs.
    """
    if not api_id or len(api_id) != 8 or not api_id.isascii() or not api_id.isdigit():
        return False

    year = int(api_id[:4])
    if year < 2000 or year > 2099:
        return False

    try:
        date(year, int(api_id[4:6]), int(api_id[6:8]))
    except ValueError:
        return False
    return True


def is_ignored_api_id(
    api_id: str | None,
    noise: NoiseDictionary,
    target_mapping: Dict[str, Dict[str, str]],
) -> bool:
    """Return True if an API ID should be ignored, unless it is a known target."""
    if not api_id:
        return False

    candidate = api_id.lower()
    if candidate in target_mapping:
        return False
    return is_common_word_id(candidate, noise) or is_date_like_id(candidate)


def extract_all_target_ids(
    all_domains: List[str],
    noise: NoiseDictionary,
    target_mapping: Dict[str, Dict[str, str]],
) -> Dict[str, str]:
    """Extract all unique Duo api-IDs from a certificate's domain list.

    Scans every domain for an ``api-<ID>.`` pattern, filters out common-word
    and date-like false positives (unless configured as a target), and
    returns a dict mapping each unique api-ID to the first domain it was
    found on.

    Returns:
        ``{api_id: first_matching_domain}``, empty dict if none found.
    """
    results: Dict[str, str] = {}
    for d in all_domains:
        domain = d.strip().lower()
        if not DOMAIN_REGEX.match(domain):
            continue
        api_id = extract_target_id(domain)
        if not api_id or is_ignored_api_id(api_id, noise, target_mapping):
            continue
        if api_id not in results:
            results[api_id] = domain
    return results


def ids_for_target(
    api_ids: List[str],
    target_email: str | None,
    target_mapping: Dict[str, Dict[str, str]],
) -> List[str]:
    """Get the api-IDs belonging to the given target (matched by email).

    If ``target_email`` is falsy, returns the first ID (or empty list).
    """
    if not target_email:
        return api_ids[:1] if api_ids else []
    return [a for a in api_ids if target_mapping.get(a, {}).get("email") == target_email]


def is_domain_excluded(domain: str, exclude_domains: List[str]) -> bool:
    """Return True if domain equals or is a subdomain of an excluded suffix.

    ``example.edu`` matches ``example.edu`` and ``*.example.edu`` but not
    ``notexample.edu`` or ``example.edu.evil.com``.
    """
    d = domain.strip().lower().rstrip(".")
    for suffix in exclude_domains:
        s = suffix.strip().lower().rstrip(".")
        if d == s or d.endswith("." + s):
            return True
    return False


def _watched_target_identity(target_info: Dict[str, Any]) -> str:
    email = (target_info.get("email") or "").strip().lower()
    if email:
        return f"email:{email}"
    name = (target_info.get("name") or "").strip().lower()
    if not name:
        raise ValueError("Watched target must have an email or name")
    return f"name:{name}"


def is_watched_target(
    watched_ids: Set[str],
    target_ids: Iterable[str],
    target_infos: Iterable[Dict[str, Any]],
    target_mapping: Dict[str, Dict[str, Any]],
    keyword_targets: Dict[str, Dict[str, Any]],
) -> bool:
    """Return True if an alert target is covered by the watched-org IDs.

    Direct ID matches are checked first. Watched IDs are then resolved through
    both target maps to organization identities, so a Duo ID and the keyword
    target derived from the same configured entry match each other.
    """
    normalized_watched = {
        watched_id.strip().lower() for watched_id in watched_ids if watched_id.strip()
    }
    if not normalized_watched:
        return False

    if any((target_id or "").strip().lower() in normalized_watched for target_id in target_ids):
        return True

    alert_identities = {
        _watched_target_identity(target_info) for target_info in target_infos if target_info
    }
    if not alert_identities:
        return False

    watched_identities = set()
    for target_id, target_info in target_mapping.items():
        if target_id.strip().lower() in normalized_watched:
            watched_identities.add(_watched_target_identity(target_info))
    for target_id, target_info in keyword_targets.items():
        if target_id.strip().lower() in normalized_watched:
            watched_identities.add(_watched_target_identity(target_info))

    return bool(alert_identities & watched_identities)


def match_keyword_targets(
    all_domains: List[str],
    keyword_targets: Dict[str, Dict],
) -> Dict[str, list]:
    """Scan certificate domains for keyword-target matches.

    For each domain split by ``.``, each subdomain part is checked for
    each keyword (case-insensitive substring match). Domains matching a
    target's ``exclude_domains`` suffix list are skipped.

    Returns:
        ``{keyword_id: [matching_domain, ...]}`` for targets with at
        least one matching domain.
    """
    results: Dict[str, list] = {}

    for domain in all_domains:
        d = domain.strip().lower()
        parts = d.split(".")
        for kw_id, target in keyword_targets.items():
            keywords = target.get("keywords", [kw_id])
            if not _matching_keywords_in_parts(parts, keywords):
                continue
            if is_domain_excluded(d, target.get("exclude_domains", [])):
                continue
            results.setdefault(kw_id, []).append(d)

    return results


def _matching_keywords_in_parts(parts: List[str], keywords: List[str]) -> List[str]:
    """Return configured keywords matching any of the domain parts."""
    return [kw for kw in keywords if any(kw.lower() in part for part in parts)]


def find_matching_keywords(all_domains: List[str], keywords: List[str]) -> List[str]:
    """Return unique configured keywords matching any supplied domain."""
    matches: List[str] = []
    seen: set[str] = set()

    for domain in all_domains:
        parts = domain.strip().lower().split(".")
        for keyword in _matching_keywords_in_parts(parts, keywords):
            normalized = keyword.lower()
            if normalized not in seen:
                seen.add(normalized)
                matches.append(keyword)

    return matches


_DUO_ATTRIBUTION_NOTE = (
    "Note: I associated this Duo API hostname with your organization via"
    " OSINT and it may not be 100% reliable. If you believe this reached"
    " the wrong organization, please let me know. It helps me improve"
    " accuracy."
)

_KEYWORD_ATTRIBUTION_NOTE = (
    "Note: This alert is based on a keyword match,"
    " which is more likely to result in false positives."
    " If you believe this is a false positive or reached the"
    " wrong organization, please let me know."
)


def _build_fuzzy_attribution_note(fuzzy_attribution: FuzzyAttribution) -> str:
    if not fuzzy_attribution.evidence:
        raise ValueError("fuzzy_attribution.evidence is required for fuzzy emails")
    lines = [
        "Note: I couldn't match this certificate directly to your organization.",
        "I associated it with you based on the following close-match evidence:",
    ]
    lines.extend(f"- {entry}" for entry in fuzzy_attribution.evidence)
    lines.append(
        "Please verify this attribution. If you believe it reached the wrong"
        " organization, please let me know."
    )
    return "\n".join(lines)


def _build_campaign_subdomain_attribution_note(
    fuzzy_attribution: FuzzyAttribution,
) -> str:
    if not fuzzy_attribution.evidence:
        raise ValueError("evidence is required for campaign subdomain attribution emails")
    lines = [
        "Note: I couldn't match this certificate directly to your organization.",
        "I associated it with you because its hostname shares a campaign subdomain with earlier"
        " alerts strongly linked to your organization:",
    ]
    lines.extend(f"- {entry}" for entry in fuzzy_attribution.evidence)
    lines.append(
        "Please verify this attribution. If you believe it reached the wrong"
        " organization, please let me know."
    )
    return "\n".join(lines)


def _build_attribution_note(fuzzy_attribution: FuzzyAttribution) -> str:
    if fuzzy_attribution.method == CAMPAIGN_SUBDOMAIN_METHOD:
        return _build_campaign_subdomain_attribution_note(fuzzy_attribution)
    return _build_fuzzy_attribution_note(fuzzy_attribution)


def build_identifier_text(
    api_ids: List[str] | None = None,
    keyword_ids: List[str] | None = None,
    matched_keywords: List[str] | None = None,
    fuzzy_attribution: FuzzyAttribution | None = None,
) -> str:
    """Build the identifier block for email templates.

    Returns the full ``{IDENTIFIER}`` replacement text — label, value, and
    attribution note — appropriate for the target type.
    """
    blocks = []
    if keyword_ids:
        if not matched_keywords:
            raise ValueError("matched_keywords is required for keyword alerts")
        keyword_text = ", ".join(matched_keywords)
        blocks.append(f"Matched keyword(s): {keyword_text}\n\n{_KEYWORD_ATTRIBUTION_NOTE}")
    elif matched_keywords:
        raise ValueError("keyword_ids is required when matched_keywords are provided")
    if api_ids:
        duo_urls = [f"https://api-{aid}.duosecurity.com" for aid in api_ids]
        duo_str = "\n".join(duo_urls)
        if fuzzy_attribution:
            note = _build_attribution_note(fuzzy_attribution)
            blocks.append(f"Duo API hostname:\n{duo_str}\n\n{note}")
        else:
            blocks.append(f"Duo API hostname:\n{duo_str}\n\n{_DUO_ATTRIBUTION_NOTE}")
    if not keyword_ids and not api_ids and fuzzy_attribution:
        blocks.append(_build_attribution_note(fuzzy_attribution))
    return "\n\n".join(blocks)


def automated_email_configured() -> bool:
    """Return whether automated SMTP email is enabled and usable."""
    return bool(EMAIL_ENABLED and SMTP_ENABLED and SMTP_HOST and SMTP_PORT and SMTP_FROM_EMAIL)


def possible_target_label() -> str:
    """Return the possible-target label appropriate for email configuration."""
    if automated_email_configured():
        return "Possible Target (unconfirmed — no email sent)"
    return "Possible Target (unconfirmed)"


def format_fuzzy_attribution(fuzzy_attribution: FuzzyAttribution) -> str:
    """Format fuzzy confidence, method, and evidence for notification channels."""
    lines = [f"{fuzzy_attribution.confidence.capitalize()} confidence — {fuzzy_attribution.method}"]
    lines.extend(f"- {entry}" for entry in fuzzy_attribution.evidence)
    if fuzzy_attribution.method == CAMPAIGN_SUBDOMAIN_METHOD:
        lines.append(
            "Please verify this attribution; it is inferred from a shared campaign subdomain."
        )
    return "\n".join(lines)


_DUO_STATUS_LABELS = {
    "valid": "✅ valid Duo",
    "invalid": "❌ invalid Duo",
    "unknown": "❔ unknown",
}


def _format_duo_id(api_id: str, duo_checks: Dict[str, DuoCheckResult] | None) -> str:
    """Format one Duo ID with its advisory status when available."""
    text = f"`{api_id}`"
    if duo_checks:
        check = duo_checks.get(api_id)
        if check:
            text += f" — {_DUO_STATUS_LABELS.get(check.status, check.status)}"
    return text


def format_duo_ids(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    duo_checks: Dict[str, DuoCheckResult] | None = None,
) -> tuple[str, str | None]:
    """Format Duo IDs and target names for display.

    Returns a ``(duo_ids_str, targets_str_or_None)`` tuple.
    For a single ID, returns ``("``abc``", None)`` — no paired targets needed.
    For multiple IDs, returns the comma-separated IDs and matching targets.
    ``duo_checks`` adds the advisory valid/invalid/unknown status.
    """
    if len(api_ids) <= 1:
        return _format_duo_id(api_ids[0], duo_checks) if api_ids else "", None
    duo_parts = [_format_duo_id(aid, duo_checks) for aid in api_ids]
    target_parts = []
    for aid in api_ids:
        ti = target_mapping.get(aid)
        target_parts.append(ti["name"] if ti else "(unknown)")
    return ", ".join(duo_parts), ", ".join(target_parts)


_DUO_CHECK_DETAIL_LIMIT = 10


def duo_similarweb_url(api_id: str) -> str:
    """Return the Similarweb traffic lookup URL for a Duo API hostname."""
    normalized = api_id.strip().lower()
    return f"https://www.similarweb.com/website/api-{normalized}.duosecurity.com/#traffic"


def format_duo_lookup_lines(
    unknown_duo_ids: List[str],
    duo_checks: Dict[str, DuoCheckResult] | None,
) -> str | None:
    """Build Similarweb lookup lines for valid, unknown Duo IDs."""
    if not unknown_duo_ids or not duo_checks:
        return None

    lines: List[str] = []
    for aid in unknown_duo_ids:
        check = duo_checks.get(aid)
        if not check or check.status != "valid":
            continue
        hostname = f"api-{aid.strip().lower()}.duosecurity.com"
        url = duo_similarweb_url(aid)
        lines.append(f"`{hostname}` — [Similarweb traffic]({url})")

    if not lines:
        return None
    if len(lines) > _DUO_CHECK_DETAIL_LIMIT:
        omitted = len(lines) - _DUO_CHECK_DETAIL_LIMIT
        lines = lines[:_DUO_CHECK_DETAIL_LIMIT]
        lines.append(f"... and {omitted} more")
    return "\n".join(lines)


def format_duo_check_lines(
    api_ids: List[str],
    duo_checks: Dict[str, DuoCheckResult] | None,
) -> str | None:
    """Build the advisory detail block for invalid/unknown Duo hostnames."""
    if not duo_checks:
        return None

    lines: List[str] = []
    invalid_count = 0
    for aid in api_ids:
        check = duo_checks.get(aid)
        if not check:
            continue
        hostname = f"api-{aid}.duosecurity.com"
        if check.status == "invalid":
            records = ", ".join(check.a_records) if check.a_records else "no A record"
            lines.append(f"❌ `{hostname}` → `{records}`")
            invalid_count += 1
        elif check.status == "unknown":
            lines.append(f"❔ `{hostname}` — DNS lookup failed")

    if not lines:
        return None
    if len(lines) > _DUO_CHECK_DETAIL_LIMIT:
        omitted = len(lines) - _DUO_CHECK_DETAIL_LIMIT
        lines = lines[:_DUO_CHECK_DETAIL_LIMIT]
        lines.append(f"... and {omitted} more")
    if invalid_count:
        lines.append("")
        lines.append("Matches the known-invalid wildcard `api-invalid.duosecurity.com`.")
    return "\n".join(lines)


_psl = PublicSuffixList(only_icann=True)


def get_base_domain(domain: str) -> str:
    """Extract the registrable domain using the Public Suffix List."""
    suffix = _psl.privatesuffix(domain)
    if suffix is not None:
        return suffix
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def is_base_domain_only_cert(all_domains: List[str]) -> bool:
    """Return True when every SAN is only its registrable base domain.

    A SAN qualifies when, after dropping one leading ``*.`` and one leading
    ``www.``, it equals its own registrable base domain. This is the shape of
    certificates auto-issued by CDNs and registrars/registrar parking
    (Cloudflare Universal SSL, GoDaddy/Afternic/Hostinger parking certs,
    registrar bulk-parking certs). Such certificates never carry
    target-specific subdomains and are pure noise for phishing detection.

    Returns False as soon as any SAN contains a real subdomain
    (e.g. ``api-12345678.example.com`` or ``blog.example.com``).
    """
    hosts: List[str] = []
    for raw in all_domains:
        host = raw.strip().lower()
        if host.startswith("*."):
            host = host[2:]
        if host.startswith("www."):
            host = host[4:]
        if not host:
            return False
        hosts.append(host)
    return bool(hosts) and all(host == get_base_domain(host) for host in hosts)


def calculate_freshness(cert_timestamp: float | None, fmt: str = "discord") -> str:
    """Calculate certificate freshness string.

    Args:
        cert_timestamp: Unix timestamp of certificate not_before, or None.
        fmt: Output format — "discord" for <t:unix:R>, "plain" for human-readable text.

    Returns:
        Formatted freshness string, or "Unknown" if timestamp is None.
    """
    if cert_timestamp is None:
        return "Unknown"

    if fmt == "discord":
        return f"<t:{int(cert_timestamp)}:R>"

    age_seconds = int(max(0, time.time() - cert_timestamp))
    if age_seconds < 60:
        return f"{age_seconds} seconds"
    if age_seconds < 3600:
        return f"{age_seconds // 60} minutes"
    return f"{age_seconds // 3600} hours"
