"""Certificate message processing for CT Watcher."""

from __future__ import annotations

import asyncio
import json
import time
import traceback
from typing import Dict, List

from .attribution import resolve_fuzzy_attribution
from .config import (
    DOMAIN_REGEX,
    ALERTED_CERTIFICATES_LIMIT,
    MAX_CERT_AGE_SECONDS,
    DISCORD_WEBHOOK,
    DISCORD_WEBHOOK_WATCHED,
    APPRISE_URLS,
    APPRISE_URLS_WATCHED,
)
from .state import state
from .domain_checks import (
    DUO_INVALID_HOSTNAME,
    check_duo_hostnames,
    is_known_attacker_domain,
    get_nameservers,
    get_domain_info,
)
from .ip_tracking import (
    get_attacker_ips_for_domain,
    resolve_and_classify,
    track_resolved_ips,
)
from .discord import send_discord_alert
from .apprise import send_apprise_alert
from .email_sender import send_automated_target_email
from .logger import log_alert_to_csv
from .early_warning_engine import early_warning_engine
from .registration_history import is_reregistered_after_recorded
from .console import log
from .models import CAMPAIGN_SUBDOMAIN_METHOD, AlertInfo, KeywordTargetMatch
from .utils import (
    duo_similarweb_url,
    extract_target_id,
    find_matching_keywords,
    is_base_domain_only_cert,
    is_ignored_api_id,
    ids_for_target,
    match_keyword_targets,
    normalize_serial,
)


# The IPng Networks 'Gouda2026h2' CT log serves empty cert data for
# PrecertLogEntry entries. certstream-server-go faithfully computes the
# hash of the empty byte sequence, resulting in SHA256("") =
# E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855.
# certkit cannot look up this bogus hash, but it can look up the
# serial number (after its ~4-5 minute indexing delay). Detect and
# skip the bogus value, falling through to the serial-based URL.
_EMPTY_SHA256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"


def _build_certkit_url(sha256: str | None, serial_number: str | None) -> str | None:
    """Build a CertKit certificate details URL.

    Uses the SHA-256 fingerprint as the preferred lookup key.  Falls back to
    the serial number when the SHA-256 is missing or is the known-bogus
    empty-string hash returned for IPng Networks precertificates.
    """
    if sha256:
        clean = sha256.replace(":", "")
        if clean.upper() != _EMPTY_SHA256:
            return f"https://www.certkit.io/tools/ct-logs/certificate?sha256={clean}"
    if serial_number:
        return f"https://www.certkit.io/tools/ct-logs/certificate?serial={serial_number}"
    return None


def _certificate_id(leaf_cert: dict) -> str | None:
    """Return a unique certificate identity: issuer + normalized serial.

    Serial numbers are unique per issuer and stable across precert/final
    entries and across CT logs, unlike SHA-256 (which differs between
    precert and final and is often the bogus empty-string hash on tiled
    logs). Returns None when the serial number is missing.
    """
    serial = normalize_serial(leaf_cert.get("serial_number") or "")
    if not serial:
        return None
    issuer = (leaf_cert.get("issuer") or {}).get("aggregated") or ""
    return f"{issuer}|{serial}"


def _serial_from_cert_id(cert_id: str) -> str:
    """Return the normalized serial portion of an issuer|serial certificate ID."""
    _, sep, serial = cert_id.rpartition("|")
    if not sep:
        raise ValueError(f"Invalid certificate ID (missing issuer separator): {cert_id!r}")
    return serial


def _certificate_already_alerted(cert_id: str) -> bool:
    """Check both the full identity and the serial fallback. Caller must hold state.lock."""
    return (
        cert_id in state.alerted_certificates
        or _serial_from_cert_id(cert_id) in state.alerted_serials
    )


def _claim_certificate(cert_id: str) -> bool:
    """Atomically claim a certificate for alerting. False if already claimed."""
    serial = _serial_from_cert_id(cert_id)
    with state.lock:
        if _certificate_already_alerted(cert_id):
            return False
        if len(state.alerted_certificates) > ALERTED_CERTIFICATES_LIMIT:
            state.clear_alerted_certificates()
        state.alerted_certificates.add(cert_id)
        state.alerted_serials.add(serial)
        return True


async def report_stats() -> None:
    """Log processing stats once per minute."""
    while True:
        await asyncio.sleep(60)
        cert_count, alerts_count = state.snapshot_and_reset_stats()
        timestamp_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        log(
            f"[{timestamp_str}] Processed {cert_count} certificates"
            f" in the last minute | Total alerts: {alerts_count}"
        )


def _dispatch_alert(alert: AlertInfo) -> None:
    """Send alert to all configured notification channels (Discord and/or Apprise)."""
    log_alert_to_csv(alert)

    # Determine watched org channels. Fuzzy matches use the canonical target
    # key rather than the mangled observed ID.
    primary_id = None
    if alert.fuzzy_attribution and alert.fuzzy_attribution.watch_key:
        primary_id = alert.fuzzy_attribution.watch_key
    elif alert.api_ids:
        primary_id = alert.api_ids[0]
    if primary_id is None and alert.keyword_matches:
        primary_id = alert.keyword_matches[0].target_id
    is_watched = primary_id is not None and primary_id in state.watched_org_ids
    watched_discord = DISCORD_WEBHOOK_WATCHED if is_watched else None
    watched_apprise = None
    if is_watched and APPRISE_URLS_WATCHED:
        watched_apprise = [u.strip() for u in APPRISE_URLS_WATCHED.split(",") if u.strip()]

    # Discord
    if DISCORD_WEBHOOK:
        send_discord_alert(alert, extra_webhook_url=watched_discord)

    # Apprise
    if APPRISE_URLS or watched_apprise:
        send_apprise_alert(alert, extra_urls=watched_apprise)


def _finalize_alert(
    domain: str,
    all_domains: List[str],
    not_before: float | None,
    is_known_attacker: bool,
    registrar: str | None,
    is_cloudflare: bool,
    nameservers_list: List[str] | None,
    all_ips: List[str] | None,
    non_cdn_ips: List[str] | None,
    confirmed_attacker_ip_matches: List[str] | None,
    reg_date: str | None,
    api_ids: List[str],
    api_id: str | None,
    certkit_url: str | None,
    sha256: str | None,
    serial_number: str | None,
    matched_keywords: List[str] | None,
    keyword: str | None = None,
    keyword_match_domains: List[str] | None = None,
    issuer: str | None = None,
) -> None:
    """Resolve targets, send per-target emails, build and dispatch alert.

    Called by ``_handle_known_attacker``, ``_handle_pattern_match``, and
    ``_handle_keyword_match`` after their handler-specific detection logic
    is complete.
    """
    # Resolve targets. Duo is the preferred primary target, but a keyword
    # match can point at a different organization; email each distinct target
    # once so mixed Duo/keyword campaigns reach every affected org.
    keyword_target = state.keyword_targets.get(keyword) if keyword else None
    keyword_matches = []
    if keyword:
        if keyword_target is None:
            raise ValueError(f"Keyword target '{keyword}' is not configured")
        if matched_keywords is None or keyword_match_domains is None:
            raise ValueError("matched_keywords and keyword_match_domains are required")
        keyword_matches = [
            KeywordTargetMatch(
                target_id=keyword,
                target_info=keyword_target,
                matched_keywords=list(matched_keywords),
                match_domains=list(keyword_match_domains),
            )
        ]

    primary_duo_id = None
    if api_id and api_id in state.target_mapping:
        primary_duo_id = api_id
    else:
        primary_duo_id = next(
            (aid for aid in api_ids if aid in state.target_mapping),
            None,
        )

    ordered_duo_ids = []
    if primary_duo_id:
        ordered_duo_ids.append(primary_duo_id)
    ordered_duo_ids.extend(
        aid for aid in api_ids if aid != primary_duo_id and aid in state.target_mapping
    )

    duo_targets = []
    seen_duo_emails = set()
    for aid in ordered_duo_ids:
        ti = state.target_mapping[aid]
        target_email = (ti.get("email") or "").strip()
        if target_email and target_email in seen_duo_emails:
            continue
        duo_targets.append((aid, ti))
        if target_email:
            seen_duo_emails.add(target_email)

    fuzzy_attribution = None
    if not duo_targets and not keyword_target:
        fuzzy_attribution = resolve_fuzzy_attribution(
            api_ids,
            all_domains,
            state.target_mapping,
            state.noise_dictionary,
            state.attribution_index,
        )

    target_info = duo_targets[0][1] if duo_targets else keyword_target
    if (
        target_info is None
        and fuzzy_attribution is not None
        and fuzzy_attribution.confidence == "high"
    ):
        target_info = fuzzy_attribution.target_info

    # Send emails — one per distinct target email. Duo targets are sent first;
    # the keyword target is an additional recipient only if its email differs.
    email_results = []
    sent_emails = set()

    for aid, ti in duo_targets:
        target_email = (ti.get("email") or "").strip()
        if target_email and target_email in sent_emails:
            continue
        ti_ids = ids_for_target(api_ids, target_email, state.target_mapping)
        status = send_automated_target_email(
            target_info=ti,
            domain=domain,
            all_domains=all_domains,
            non_cdn_ips=non_cdn_ips,
            target_api_ids=ti_ids,
        )
        email_results.append((ti["name"], status))
        if target_email:
            sent_emails.add(target_email)

    if keyword_target:
        target_email = (keyword_target.get("email") or "").strip()
        if not target_email or target_email not in sent_emails:
            status = send_automated_target_email(
                target_info=keyword_target,
                domain=domain,
                all_domains=all_domains,
                non_cdn_ips=non_cdn_ips,
                target_api_ids=[],
                keyword=keyword,
                matched_keywords=matched_keywords,
            )
            email_results.append((keyword_target["name"], status))
            if target_email:
                sent_emails.add(target_email)

    if not duo_targets and not keyword_target:
        if fuzzy_attribution is not None and fuzzy_attribution.confidence == "high":
            status = send_automated_target_email(
                target_info=target_info,
                domain=domain,
                all_domains=all_domains,
                non_cdn_ips=non_cdn_ips,
                target_api_ids=api_ids,
                fuzzy_attribution=fuzzy_attribution,
            )
            email_results.append((target_info["name"], status))
        else:
            ti_ids = ids_for_target(api_ids, None, state.target_mapping)
            status = send_automated_target_email(
                target_info=None,
                domain=domain,
                all_domains=all_domains,
                non_cdn_ips=non_cdn_ips,
                target_api_ids=ti_ids,
            )
            email_results.append(("unknown", status))

    # Build combined email status
    lines = []
    sent_count = 0
    for name, s in email_results:
        if s.state == "sent":
            sent_count += 1
            lines.append(f"✅ {name} — {s.details}")
        elif s.state == "failed":
            lines.append(f"❌ {name} — {s.details}")
        else:
            lines.append(f"⏭️ {name} — {s.details}")

    email_status_details = "\n".join(lines) if lines else "No emails sent"
    if sent_count > 0:
        email_status_state = "sent"
    elif any(s.state == "failed" for _, s in email_results):
        email_status_state = "failed"
    else:
        email_status_state = "skipped"

    duo_checks = check_duo_hostnames(api_ids)
    unknown_duo_ids = [aid for aid in api_ids if aid not in state.target_mapping]
    for aid, check in duo_checks.items():
        if check.status == "invalid":
            log(
                f"    -> Duo ID {aid}: INVALID Duo hostname"
                f" (A: {', '.join(check.a_records)}; matches {DUO_INVALID_HOSTNAME})"
            )
        elif check.status == "unknown":
            log(f"    -> Duo ID {aid}: Duo hostname check UNKNOWN (DNS lookup failed)")
        elif check.status == "valid" and aid in unknown_duo_ids:
            log(
                f"    -> Duo ID {aid}: VALID Duo hostname (unknown target)"
                f" — {duo_similarweb_url(aid)}"
            )

    try:
        reregistered = is_reregistered_after_recorded(domain, reg_date)
    except Exception as e:
        log(f"[!] Re-registration check failed for {domain}: {e}")
        reregistered = False

    alert = AlertInfo(
        domain=domain,
        all_domains=all_domains,
        not_before=not_before,
        is_known_attacker=is_known_attacker,
        registrar=registrar,
        is_cloudflare=is_cloudflare,
        nameservers_list=nameservers_list,
        all_ips=all_ips,
        non_cdn_ips=non_cdn_ips,
        confirmed_attacker_ip_matches=confirmed_attacker_ip_matches,
        reg_date=reg_date,
        email_status_details=email_status_details,
        email_status_state=email_status_state,
        target_info=target_info,
        api_ids=api_ids,
        certkit_url=certkit_url,
        sha256=sha256,
        serial_number=serial_number,
        issuer=issuer,
        keyword_matches=keyword_matches,
        duo_checks=duo_checks,
        fuzzy_attribution=fuzzy_attribution,
        unknown_duo_ids=unknown_duo_ids,
        reregistered=reregistered,
    )

    resolved_targets = []
    for _, ti in duo_targets:
        target_email = (ti.get("email") or "").strip()
        resolved_ids = ids_for_target(api_ids, target_email, state.target_mapping)
        resolved_targets.append((ti, resolved_ids))
    if keyword_target:
        resolved_emails = {(ti.get("email") or "").strip().lower() for ti, _ in resolved_targets}
        keyword_email = (keyword_target.get("email") or "").strip().lower()
        if keyword_email not in resolved_emails:
            resolved_targets.append((keyword_target, []))
    if (
        fuzzy_attribution is not None
        and fuzzy_attribution.confidence == "high"
        and fuzzy_attribution.method != CAMPAIGN_SUBDOMAIN_METHOD
    ):
        resolved_targets = [(fuzzy_attribution.target_info, api_ids)]

    alert_key = (serial_number or "").strip() or (sha256 or "").strip() or f"{domain}:{not_before}"
    if resolved_targets:
        for resolved_target, resolved_ids in resolved_targets:
            state.attribution_index.record_attributed_alert(
                api_ids=resolved_ids,
                all_domains=all_domains,
                target_info=resolved_target,
                alert_key=alert_key,
                noise_dictionary=state.noise_dictionary,
            )

    state.attribution_index.record_snapshot_attribution(
        api_ids=api_ids,
        all_domains=all_domains,
        target_mapping=state.target_mapping,
        keyword_targets=state.keyword_targets,
        noise_dictionary=state.noise_dictionary,
    )

    _dispatch_alert(alert)
    state.increment_alerts_count()


def _handle_known_attacker(
    domain: str,
    all_domains: List[str],
    cert_id: str,
    not_before: float | None,
    certkit_url: str | None = None,
    sha256: str | None = None,
    serial_number: str | None = None,
    api_ids: List[str] | None = None,
    keyword: str | None = None,
    keyword_match_domains: List[str] | None = None,
    matched_keywords: List[str] | None = None,
    issuer: str | None = None,
) -> bool:
    """Handle known attacker domain detection. Returns True if alert was sent."""
    if not _claim_certificate(cert_id):
        log(f"[~] Skipping {domain} (certificate already alerted)")
        return False

    # Get nameserver and registrar info
    is_cloudflare, nameservers_list = get_nameservers(domain)
    registrar, reg_date = get_domain_info(domain)

    # Resolve and track IP addresses
    all_ips, non_cdn_ips = get_attacker_ips_for_domain(domain)
    confirmed_attacker_ip_matches = sorted(ip for ip in all_ips if ip in state.known_attacker_ips)

    log(
        f"[!] KNOWN ATTACKER DOMAIN DETECTED: {domain}"
        f" (Registrar: {registrar}, IPs: {len(all_ips)},"
        f" Blockable: {len(non_cdn_ips)})"
    )

    # Known attacker domains are always high confidence
    if api_ids is None:
        api_ids = []
    if not api_ids:
        seen = set()
        for d in all_domains:
            candidate_id = extract_target_id(d.strip().lower())
            if candidate_id and not is_ignored_api_id(
                candidate_id, state.noise_dictionary, state.target_mapping
            ):
                seen.add(candidate_id)
        api_ids = list(seen)

    api_id = api_ids[0] if api_ids else None

    _finalize_alert(
        domain=domain,
        all_domains=all_domains,
        not_before=not_before,
        is_known_attacker=True,
        registrar=registrar,
        is_cloudflare=is_cloudflare,
        nameservers_list=nameservers_list,
        all_ips=all_ips,
        non_cdn_ips=non_cdn_ips,
        confirmed_attacker_ip_matches=confirmed_attacker_ip_matches,
        reg_date=reg_date,
        api_ids=api_ids,
        api_id=api_id,
        certkit_url=certkit_url,
        sha256=sha256,
        serial_number=serial_number,
        issuer=issuer,
        keyword=keyword,
        keyword_match_domains=keyword_match_domains,
        matched_keywords=matched_keywords,
    )
    return True


def _handle_pattern_match(
    domain: str,
    all_domains: List[str],
    cert_id: str,
    not_before: float | None,
    certkit_url: str | None = None,
    sha256: str | None = None,
    serial_number: str | None = None,
    api_ids: List[str] | None = None,
    keyword: str | None = None,
    keyword_match_domains: List[str] | None = None,
    matched_keywords: List[str] | None = None,
    issuer: str | None = None,
) -> bool:
    """Handle pattern match detection. Returns True if alert was sent."""
    log(f"[+] Potential match: {domain}")

    # Only alert if multiple domains in certificate
    if len(all_domains) <= 1:
        log(f"[~] Skipping {domain} (only single domain in certificate)")
        return False

    # Get nameserver and registrar info
    is_cloudflare, nameservers_list = get_nameservers(domain)
    registrar, reg_date = get_domain_info(domain)

    # Resolve IPs for confidence check — tracking deferred until high confidence confirmed
    all_ips, non_cdn_ips = resolve_and_classify(domain)
    confirmed_attacker_ip_matches = sorted(ip for ip in all_ips if ip in state.known_attacker_ips)

    # Determine confidence level
    # High confidence if:
    # 1. The extracted ID matches a known target (in target_mapping), OR
    # 2. Cloudflare nameservers AND multiple domains AND 8-char hex ID, OR
    # 3. Confirmed attacker IP match
    #
    # Unknown 5-char alphanumeric IDs are always low confidence to avoid
    # alert fatigue
    api_id = extract_target_id(domain)
    if api_ids is None:
        api_ids = [api_id] if api_id else []
    is_known_target = any(aid in state.target_mapping for aid in api_ids) if api_ids else False
    is_8char_hex = api_id and len(api_id) == 8 and all(c in "0123456789abcdef" for c in api_id)

    has_confirmed_attacker_ip_match = bool(confirmed_attacker_ip_matches)
    high_confidence = bool(
        is_known_target
        or (is_cloudflare and len(all_domains) > 1 and is_8char_hex)
        or has_confirmed_attacker_ip_match
    )

    if not high_confidence:
        log(f"[~] Skipping {domain} (low confidence - no alert)")
        return False

    if not _claim_certificate(cert_id):
        log(f"[~] Skipping {domain} (certificate already alerted)")
        return False

    # High confidence confirmed — now track IPs
    track_resolved_ips(all_ips, non_cdn_ips, domain)

    cf_status = "Cloudflare" if is_cloudflare else "Non-Cloudflare"
    log(
        f"[!] ALERT [HIGH]: Multiple domains ({len(all_domains)}),"
        f" {cf_status} NS: {domain} (Registrar: {registrar},"
        f" IPs: {len(all_ips)}, Blockable: {len(non_cdn_ips)})"
    )

    if len(api_ids) > 1:
        log(f"    -> Multi-Duo ({len(api_ids)} IDs): {', '.join(api_ids)}")
    if is_known_target and api_id:
        known_targets = [aid for aid in api_ids if aid in state.target_mapping]
        for kt in known_targets:
            log(f"    -> Known target: {state.target_mapping[kt]['name']}")
    elif has_confirmed_attacker_ip_match:
        log(
            f"    -> Escalated to HIGH via known attacker IP match:"
            f" {', '.join(confirmed_attacker_ip_matches)}"
        )
    elif is_cloudflare and is_8char_hex:
        log("    -> 8-char hex + Cloudflare nameservers")

    _finalize_alert(
        domain=domain,
        all_domains=all_domains,
        not_before=not_before,
        is_known_attacker=False,
        registrar=registrar,
        is_cloudflare=is_cloudflare,
        nameservers_list=nameservers_list,
        all_ips=all_ips,
        non_cdn_ips=non_cdn_ips,
        confirmed_attacker_ip_matches=confirmed_attacker_ip_matches,
        reg_date=reg_date,
        api_ids=api_ids,
        api_id=api_id,
        certkit_url=certkit_url,
        sha256=sha256,
        serial_number=serial_number,
        issuer=issuer,
        matched_keywords=matched_keywords,
        keyword=keyword,
        keyword_match_domains=keyword_match_domains,
    )
    return True


def _handle_keyword_match(
    domain: str,
    all_domains: List[str],
    cert_id: str,
    not_before: float | None,
    keyword: str,
    keyword_match_domains: List[str],
    certkit_url: str | None = None,
    sha256: str | None = None,
    serial_number: str | None = None,
    matched_keywords: List[str] | None = None,
    issuer: str | None = None,
) -> bool:
    """Handle keyword-only match (no known attacker, no Duo pattern).

    Only alerts when a confirmed attacker IP match is found, to keep
    false positives under control for targets that don't use Duo.
    """
    target_info = state.keyword_targets.get(keyword)
    if not target_info:
        log(f"[~] Skipping keyword '{keyword}' (not in keyword_targets)")
        return False

    log(f"[+] Potential keyword match: {domain} ({keyword} -> {target_info['name']})")

    is_cloudflare, nameservers_list = get_nameservers(domain)
    registrar, reg_date = get_domain_info(domain)
    all_ips, non_cdn_ips = resolve_and_classify(domain)
    confirmed_attacker_ip_matches = sorted(ip for ip in all_ips if ip in state.known_attacker_ips)

    has_confirmed_attacker_ip = bool(confirmed_attacker_ip_matches)

    if not has_confirmed_attacker_ip:
        cf_tag = "CF" if is_cloudflare else "Non-CF"
        log(
            f"[~] Skipping {domain} ({keyword} -> {target_info['name']})"
            f" — low confidence ({cf_tag}, no attacker IP match,"
            f" {len(all_domains)} domain(s) in cert)"
        )
        return False

    if not _claim_certificate(cert_id):
        log(f"[~] Skipping {domain} (certificate already alerted)")
        return False

    track_resolved_ips(all_ips, non_cdn_ips, domain)
    log(
        f"[!] ALERT [KEYWORD]: {domain} ({keyword} -> {target_info['name']})"
        f" — escalated via attacker IP match:"
        f" {', '.join(confirmed_attacker_ip_matches)}"
    )

    _finalize_alert(
        domain=domain,
        all_domains=all_domains,
        not_before=not_before,
        is_known_attacker=False,
        registrar=registrar,
        is_cloudflare=is_cloudflare,
        nameservers_list=nameservers_list,
        all_ips=all_ips,
        non_cdn_ips=non_cdn_ips,
        confirmed_attacker_ip_matches=confirmed_attacker_ip_matches,
        reg_date=reg_date,
        api_ids=[],
        api_id=None,
        certkit_url=certkit_url,
        sha256=sha256,
        serial_number=serial_number,
        issuer=issuer,
        keyword=keyword,
        keyword_match_domains=keyword_match_domains,
        matched_keywords=matched_keywords,
    )
    return True


def process_message(message_str: str) -> None:
    """Process incoming CT log message from certstream server."""
    try:
        try:
            message = json.loads(message_str)
        except json.JSONDecodeError as e:
            log(f"[!] JSON decode error: {e}")
            return

        msg_type = message.get("message_type")
        if msg_type != "certificate_update":
            return

        data = message.get("data", {})
        leaf_cert = data.get("leaf_cert", {})
        all_domains = leaf_cert.get("all_domains", []) or []

        if not all_domains:
            return

        # Create unique certificate identifier (issuer + serial)
        issuer = (leaf_cert.get("issuer") or {}).get("aggregated") or ""
        cert_id = _certificate_id(leaf_cert)
        if cert_id is None:
            log("[!] Skipping certificate without serial number")
            return

        sha256 = leaf_cert.get("sha256")
        serial_number = leaf_cert.get("serial_number")
        not_before = leaf_cert.get("not_before")
        certkit_url = _build_certkit_url(sha256, serial_number)

        # Check if already processed
        with state.lock:
            if _certificate_already_alerted(cert_id):
                return

        # Certificate freshness guard -- do not remove.
        # Some CT logs lag behind or re-emit older certificates, and the
        # in-memory dedup set starts empty after a restart, so stale certs
        # can arrive looking new and fire alerts (seen with month-old
        # certs). Let's Encrypt backdates notBefore by ~1 hour, so
        # MAX_CERT_AGE_SECONDS (2h) clears that plus log lag while still
        # rejecting genuinely old certificates.
        if not isinstance(not_before, (int, float)):
            log(f"[!] Skipping certificate with invalid not_before: {not_before!r}")
            return
        if time.time() - not_before > MAX_CERT_AGE_SECONDS:
            return

        # Early-warning candidates are queued off the alert path. No DNS or
        # file I/O happens here.
        early_warning_engine.enqueue_certificate(leaf_cert, all_domains)

        # Update stats
        state.increment_cert_count()

        # First pass: collect Duo api-IDs, known attacker domains, and keyword matches
        known_attacker_domains = []
        matched_patterns = {}
        keyword_matches: Dict[str, list] = {}

        for d in all_domains:
            try:
                domain = d.strip().lower()

                if is_known_attacker_domain(domain, state.known_attacker_domains):
                    known_attacker_domains.append(domain)
                    continue

                if DOMAIN_REGEX.match(domain):
                    aid = extract_target_id(domain)
                    if aid and not is_ignored_api_id(
                        aid, state.noise_dictionary, state.target_mapping
                    ):
                        if aid not in matched_patterns:
                            matched_patterns[aid] = domain

            except Exception as e:
                log(f"[!] Error processing domain {d}: {e}")
                continue

        # Run keyword scan against all domains (including known attacker
        # ones — so we can enrich the known-attacker alert with the correct
        # target info even when no Duo ID is present).
        if state.keyword_targets:
            keyword_matches = match_keyword_targets(all_domains, state.keyword_targets)

        all_api_ids = sorted(matched_patterns.keys())

        if known_attacker_domains:
            # Auto-generated base-domain certificates (Cloudflare Universal
            # SSL, registrar/CDN parking) for known attacker domains contain
            # only the apex, www., and *. forms — no target subdomain and
            # nothing actionable. Claim the certificate so precert/final and
            # multi-log retransmissions stay silent, then log a single line
            # as a canary: repeated or new-serial appearances indicate a
            # change in attacker behavior worth investigating.
            if is_base_domain_only_cert(all_domains):
                if _claim_certificate(cert_id):
                    log(
                        f"[~] Skipping auto-generated base-domain certificate for"
                        f" known attacker domain: {all_domains[0]}"
                        f" ({len(all_domains)} SAN(s))"
                    )
                return

            # If any known-attacker domain also matched a keyword, enrich
            # the alert so target_info is populated correctly.
            first_domain = known_attacker_domains[0]
            ka_keyword = None
            ka_kw_domains = None
            ka_matched_keywords = None
            for kw_id, kw_domains in keyword_matches.items():
                safe = [d.strip().lower() for d in known_attacker_domains]
                matching = [d for d in kw_domains if d in safe]
                if matching:
                    ka_keyword = kw_id
                    ka_kw_domains = matching
                    target = state.keyword_targets[kw_id]
                    ka_matched_keywords = find_matching_keywords(
                        matching,
                        target.get("keywords", [kw_id]),
                    )
                    break
            _handle_known_attacker(
                first_domain,
                all_domains,
                cert_id,
                not_before,
                certkit_url,
                sha256,
                serial_number,
                api_ids=all_api_ids,
                keyword=ka_keyword,
                keyword_match_domains=ka_kw_domains,
                matched_keywords=ka_matched_keywords,
                issuer=issuer,
            )
        elif matched_patterns:
            # A pattern match can also carry a keyword for a different
            # organization (attackers sometimes mix Duo IDs and keywords).
            # Pass the first keyword match through so both targets are emailed.
            kw_id = None
            kw_domains = None
            kw_matched_keywords = None
            for candidate_id, candidate_domains in keyword_matches.items():
                if candidate_id not in state.keyword_targets:
                    continue
                kw_id = candidate_id
                kw_domains = candidate_domains
                target = state.keyword_targets[candidate_id]
                kw_matched_keywords = find_matching_keywords(
                    candidate_domains,
                    target.get("keywords", [candidate_id]),
                )
                break
            _handle_pattern_match(
                list(matched_patterns.values())[0],
                all_domains,
                cert_id,
                not_before,
                certkit_url,
                sha256,
                serial_number,
                api_ids=all_api_ids,
                keyword=kw_id,
                keyword_match_domains=kw_domains,
                matched_keywords=kw_matched_keywords,
                issuer=issuer,
            )
        elif keyword_matches:
            # Keyword-only matches — each unique keyword fires its own
            # handler (high-confidence only if backed by attacker IP).
            seen_kw = set()
            for kw_id, kw_domains in keyword_matches.items():
                if kw_id in seen_kw:
                    continue
                if kw_id not in state.keyword_targets:
                    continue
                seen_kw.add(kw_id)
                target = state.keyword_targets[kw_id]
                kw_matched_keywords = find_matching_keywords(
                    kw_domains,
                    target.get("keywords", [kw_id]),
                )
                _handle_keyword_match(
                    kw_domains[0],
                    all_domains,
                    cert_id,
                    not_before,
                    kw_id,
                    kw_domains,
                    certkit_url,
                    sha256,
                    serial_number,
                    matched_keywords=kw_matched_keywords,
                    issuer=issuer,
                )

    except Exception as e:
        log(f"[!] Error in process_message: {e}")
        log(traceback.format_exc())
