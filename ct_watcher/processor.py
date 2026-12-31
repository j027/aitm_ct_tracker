"""Certificate message processing for CT Watcher."""

from __future__ import annotations

import asyncio
import json
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Dict, List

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
from .models import (
    CAMPAIGN_SUBDOMAIN_METHOD,
    AlertInfo,
    DuoCheckResult,
    FuzzyAttribution,
    KeywordTargetMatch,
)
from .utils import (
    duo_similarweb_url,
    extract_target_id,
    find_matching_keywords,
    is_base_domain_only_cert,
    is_ignored_api_id,
    is_watched_target,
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


@dataclass
class _EmailRecipient:
    target_info: Dict[str, Any]
    target_api_ids: List[str] = field(default_factory=list)
    keyword_matches: List[KeywordTargetMatch] = field(default_factory=list)


@dataclass(frozen=True)
class _AlertMetadata:
    domain: str
    all_domains: List[str]
    not_before: float | None
    is_known_attacker: bool
    registrar: str | None
    is_cloudflare: bool
    nameservers_list: List[str] | None
    all_ips: List[str] | None
    non_cdn_ips: List[str] | None
    confirmed_attacker_ip_matches: List[str] | None
    reg_date: str | None
    api_ids: List[str]
    api_id: str | None
    certkit_url: str | None
    sha256: str | None
    serial_number: str | None
    issuer: str | None


@dataclass
class _ResolvedTargets:
    duo_targets: List[tuple[str, Dict[str, Any]]]
    keyword_matches: List[KeywordTargetMatch]
    recipients: List[_EmailRecipient]
    primary_target: Dict[str, Any] | None
    fuzzy_attribution: FuzzyAttribution | None


@dataclass(frozen=True)
class _EmailDeliveryResult:
    details: str
    state: str


@dataclass(frozen=True)
class _CertificateScan:
    known_attacker_domains: List[str]
    matched_patterns: Dict[str, str]
    keyword_matches: List[KeywordTargetMatch]
    all_api_ids: List[str]


@dataclass(frozen=True)
class _CertificateMessage:
    all_domains: List[str]
    cert_id: str
    not_before: float
    certkit_url: str | None
    sha256: str | None
    serial_number: str | None
    issuer: str


def _ordered_unique(values):
    result = []
    seen = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _build_keyword_match(
    target_id: str,
    target_info: Dict[str, Any],
    match_domains: List[str],
) -> KeywordTargetMatch:
    matched_keywords = find_matching_keywords(
        match_domains,
        target_info.get("keywords", [target_id]),
    )
    return KeywordTargetMatch(
        target_id=target_id,
        target_info=target_info,
        matched_keywords=matched_keywords,
        match_domains=list(match_domains),
    )


def _resolve_alert_targets(
    metadata: _AlertMetadata,
    keyword_matches: List[KeywordTargetMatch] | None,
) -> _ResolvedTargets:
    """Resolve Duo/keyword/fuzzy targets and group email recipients."""
    keyword_matches = list(keyword_matches or [])

    primary_duo_id = None
    if metadata.api_id and metadata.api_id in state.target_mapping:
        primary_duo_id = metadata.api_id
    else:
        primary_duo_id = next(
            (aid for aid in metadata.api_ids if aid in state.target_mapping),
            None,
        )

    ordered_duo_ids = []
    if primary_duo_id:
        ordered_duo_ids.append(primary_duo_id)
    ordered_duo_ids.extend(
        aid for aid in metadata.api_ids if aid != primary_duo_id and aid in state.target_mapping
    )
    duo_targets = [(aid, state.target_mapping[aid]) for aid in ordered_duo_ids]

    fuzzy_attribution = None
    if not duo_targets and not keyword_matches:
        fuzzy_attribution = resolve_fuzzy_attribution(
            metadata.api_ids,
            metadata.all_domains,
            state.target_mapping,
            state.noise_dictionary,
            state.attribution_index,
        )

    target_info = duo_targets[0][1] if duo_targets else None
    if target_info is None and keyword_matches:
        target_info = keyword_matches[0].target_info
    if (
        target_info is None
        and fuzzy_attribution is not None
        and fuzzy_attribution.confidence == "high"
    ):
        target_info = fuzzy_attribution.target_info

    recipients = []
    recipients_by_email = {}

    def recipient_for(ti):
        email = (ti.get("email") or "").strip().lower()
        if email and email in recipients_by_email:
            return recipients_by_email[email]
        recipient = _EmailRecipient(target_info=ti)
        recipients.append(recipient)
        if email:
            recipients_by_email[email] = recipient
        return recipient

    for aid, ti in duo_targets:
        recipient = recipient_for(ti)
        recipient.target_api_ids.append(aid)
    for match in keyword_matches:
        recipient = recipient_for(match.target_info)
        recipient.keyword_matches.append(match)

    return _ResolvedTargets(
        duo_targets=duo_targets,
        keyword_matches=keyword_matches,
        recipients=recipients,
        primary_target=target_info,
        fuzzy_attribution=fuzzy_attribution,
    )


def _deliver_alert_emails(
    metadata: _AlertMetadata,
    resolved: _ResolvedTargets,
) -> _EmailDeliveryResult:
    """Send target emails and summarize their delivery status."""
    email_results = []
    if resolved.recipients:
        for recipient in resolved.recipients:
            keyword_ids = _ordered_unique(match.target_id for match in recipient.keyword_matches)
            matched_keywords = _ordered_unique(
                keyword for match in recipient.keyword_matches for keyword in match.matched_keywords
            )
            status = send_automated_target_email(
                target_info=recipient.target_info,
                domain=metadata.domain,
                all_domains=metadata.all_domains,
                non_cdn_ips=metadata.non_cdn_ips,
                target_api_ids=recipient.target_api_ids,
                keyword_target_ids=keyword_ids,
                matched_keywords=matched_keywords,
            )
            email_results.append((recipient.target_info["name"], status))
    elif resolved.fuzzy_attribution is not None and resolved.fuzzy_attribution.confidence == "high":
        target_info = resolved.primary_target
        if target_info is None:
            raise ValueError("High-confidence fuzzy attribution is missing target info")
        status = send_automated_target_email(
            target_info=target_info,
            domain=metadata.domain,
            all_domains=metadata.all_domains,
            non_cdn_ips=metadata.non_cdn_ips,
            target_api_ids=metadata.api_ids,
            fuzzy_attribution=resolved.fuzzy_attribution,
        )
        email_results.append((target_info["name"], status))
    else:
        ti_ids = ids_for_target(metadata.api_ids, None, state.target_mapping)
        status = send_automated_target_email(
            target_info=None,
            domain=metadata.domain,
            all_domains=metadata.all_domains,
            non_cdn_ips=metadata.non_cdn_ips,
            target_api_ids=ti_ids,
        )
        email_results.append(("unknown", status))

    lines = []
    sent_count = 0
    for name, status in email_results:
        if status.state == "sent":
            sent_count += 1
            lines.append(f"✅ {name} — {status.details}")
        elif status.state == "failed":
            lines.append(f"❌ {name} — {status.details}")
        else:
            lines.append(f"⏭️ {name} — {status.details}")

    details = "\n".join(lines) if lines else "No emails sent"
    if sent_count > 0:
        delivery_state = "sent"
    elif any(status.state == "failed" for _, status in email_results):
        delivery_state = "failed"
    else:
        delivery_state = "skipped"
    return _EmailDeliveryResult(details=details, state=delivery_state)


def _record_alert_attribution(
    metadata: _AlertMetadata,
    resolved: _ResolvedTargets,
) -> None:
    """Record direct target attribution and campaign snapshot evidence."""
    resolved_targets = []
    for _, target_info in resolved.duo_targets:
        target_email = (target_info.get("email") or "").strip()
        resolved_ids = ids_for_target(metadata.api_ids, target_email, state.target_mapping)
        resolved_targets.append((target_info, resolved_ids))
    for match in resolved.keyword_matches:
        resolved_targets.append((match.target_info, []))

    fuzzy_attribution = resolved.fuzzy_attribution
    if (
        fuzzy_attribution is not None
        and fuzzy_attribution.confidence == "high"
        and fuzzy_attribution.method != CAMPAIGN_SUBDOMAIN_METHOD
    ):
        resolved_targets = [(fuzzy_attribution.target_info, metadata.api_ids)]

    alert_key = (
        (metadata.serial_number or "").strip()
        or (metadata.sha256 or "").strip()
        or f"{metadata.domain}:{metadata.not_before}"
    )
    for resolved_target, resolved_ids in resolved_targets:
        state.attribution_index.record_attributed_alert(
            api_ids=resolved_ids,
            all_domains=metadata.all_domains,
            target_info=resolved_target,
            alert_key=alert_key,
            noise_dictionary=state.noise_dictionary,
        )

    state.attribution_index.record_snapshot_attribution(
        api_ids=metadata.api_ids,
        all_domains=metadata.all_domains,
        target_mapping=state.target_mapping,
        keyword_targets=state.keyword_targets,
        noise_dictionary=state.noise_dictionary,
    )


def _build_alert_info(
    metadata: _AlertMetadata,
    resolved: _ResolvedTargets,
    email_delivery: _EmailDeliveryResult,
    duo_checks: Dict[str, DuoCheckResult],
    unknown_duo_ids: List[str],
    reregistered: bool,
) -> AlertInfo:
    """Assemble all gathered data into the alert payload."""
    return AlertInfo(
        domain=metadata.domain,
        all_domains=metadata.all_domains,
        not_before=metadata.not_before,
        is_known_attacker=metadata.is_known_attacker,
        registrar=metadata.registrar,
        is_cloudflare=metadata.is_cloudflare,
        nameservers_list=metadata.nameservers_list,
        all_ips=metadata.all_ips,
        non_cdn_ips=metadata.non_cdn_ips,
        confirmed_attacker_ip_matches=metadata.confirmed_attacker_ip_matches,
        reg_date=metadata.reg_date,
        email_status_details=email_delivery.details,
        email_status_state=email_delivery.state,
        target_info=resolved.primary_target,
        api_ids=metadata.api_ids,
        certkit_url=metadata.certkit_url,
        sha256=metadata.sha256,
        serial_number=metadata.serial_number,
        issuer=metadata.issuer,
        keyword_matches=resolved.keyword_matches,
        duo_checks=duo_checks,
        fuzzy_attribution=resolved.fuzzy_attribution,
        unknown_duo_ids=unknown_duo_ids,
        reregistered=reregistered,
    )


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

    # Determine watched org channels. Fuzzy matches use only the canonical
    # target key, never the mangled observed ID.
    if alert.fuzzy_attribution and alert.fuzzy_attribution.watch_key:
        target_ids = [alert.fuzzy_attribution.watch_key]
        target_infos = [alert.fuzzy_attribution.target_info]
    else:
        target_ids = list(alert.api_ids) + [match.target_id for match in alert.keyword_matches]
        target_infos = [
            state.target_mapping[aid] for aid in alert.api_ids if aid in state.target_mapping
        ]
        target_infos.extend(match.target_info for match in alert.keyword_matches)
    is_watched = is_watched_target(
        state.watched_org_ids,
        target_ids,
        target_infos,
        state.target_mapping,
        state.keyword_targets,
    )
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


def _check_and_log_duo_hostnames(
    api_ids: List[str],
) -> tuple[Dict[str, DuoCheckResult], List[str]]:
    """Check Duo API hostnames, log results, and return checks plus unknown IDs."""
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
    return duo_checks, unknown_duo_ids


def _finalize_alert(
    metadata: _AlertMetadata,
    keyword_matches: List[KeywordTargetMatch] | None = None,
) -> None:
    """Resolve targets, send per-target emails, build and dispatch alert."""
    resolved = _resolve_alert_targets(metadata, keyword_matches)
    email_delivery = _deliver_alert_emails(metadata, resolved)
    duo_checks, unknown_duo_ids = _check_and_log_duo_hostnames(metadata.api_ids)

    try:
        reregistered = is_reregistered_after_recorded(metadata.domain, metadata.reg_date)
    except Exception as e:
        log(f"[!] Re-registration check failed for {metadata.domain}: {e}")
        reregistered = False

    _record_alert_attribution(metadata, resolved)
    alert = _build_alert_info(
        metadata,
        resolved,
        email_delivery,
        duo_checks,
        unknown_duo_ids,
        reregistered,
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
    keyword_matches: List[KeywordTargetMatch] | None = None,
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

    metadata = _AlertMetadata(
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
    )
    _finalize_alert(metadata, keyword_matches=keyword_matches)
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
    keyword_matches: List[KeywordTargetMatch] | None = None,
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

    metadata = _AlertMetadata(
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
    )
    _finalize_alert(metadata, keyword_matches=keyword_matches)
    return True


def _handle_keyword_match(
    all_domains: List[str],
    cert_id: str,
    not_before: float | None,
    keyword_matches: List[KeywordTargetMatch],
    certkit_url: str | None = None,
    sha256: str | None = None,
    serial_number: str | None = None,
    issuer: str | None = None,
) -> bool:
    """Handle keyword-only match (no known attacker, no Duo pattern).

    Only alerts when a confirmed attacker IP match is found, to keep
    false positives under control for targets that don't use Duo.
    """
    if not keyword_matches:
        return False

    candidate_domains = _ordered_unique(
        domain for match in keyword_matches for domain in match.match_domains
    )
    target_names = ", ".join(
        f"{match.target_id} -> {match.target_info['name']}" for match in keyword_matches
    )
    log(f"[+] Potential keyword match: {target_names}")

    resolved = None
    for candidate_domain in candidate_domains:
        all_ips, non_cdn_ips = resolve_and_classify(candidate_domain)
        confirmed_attacker_ip_matches = sorted(
            ip for ip in all_ips if ip in state.known_attacker_ips
        )
        if confirmed_attacker_ip_matches:
            resolved = (
                candidate_domain,
                all_ips,
                non_cdn_ips,
                confirmed_attacker_ip_matches,
            )
            break

    if resolved is None:
        log(
            f"[~] Skipping keyword match ({target_names})"
            f" — low confidence (no attacker IP match,"
            f" {len(all_domains)} domain(s) in cert)"
        )
        return False

    domain, all_ips, non_cdn_ips, confirmed_attacker_ip_matches = resolved

    if not _claim_certificate(cert_id):
        log(f"[~] Skipping {domain} (certificate already alerted)")
        return False

    is_cloudflare, nameservers_list = get_nameservers(domain)
    registrar, reg_date = get_domain_info(domain)
    track_resolved_ips(all_ips, non_cdn_ips, domain)
    log(
        f"[!] ALERT [KEYWORD]: {domain} ({target_names})"
        f" — escalated via attacker IP match:"
        f" {', '.join(confirmed_attacker_ip_matches)}"
    )

    metadata = _AlertMetadata(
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
    )
    _finalize_alert(metadata, keyword_matches=keyword_matches)
    return True


def _scan_certificate(all_domains: List[str]) -> _CertificateScan:
    """Scan certificate SANs for known attackers, Duo patterns, and keywords."""
    known_attacker_domains = []
    matched_patterns = {}
    keyword_scan: Dict[str, list] = {}

    for d in all_domains:
        try:
            domain = d.strip().lower()

            if is_known_attacker_domain(domain, state.known_attacker_domains):
                known_attacker_domains.append(domain)
                continue

            if DOMAIN_REGEX.match(domain):
                aid = extract_target_id(domain)
                if aid and not is_ignored_api_id(aid, state.noise_dictionary, state.target_mapping):
                    if aid not in matched_patterns:
                        matched_patterns[aid] = domain

        except Exception as e:
            log(f"[!] Error processing domain {d}: {e}")
            continue

    # Run keyword scan against all domains (including known attacker ones —
    # so we can enrich the known-attacker alert with the correct target info
    # even when no Duo ID is present).
    if state.keyword_targets:
        keyword_scan = match_keyword_targets(all_domains, state.keyword_targets)

    keyword_matches = [
        _build_keyword_match(
            target_id,
            state.keyword_targets[target_id],
            match_domains,
        )
        for target_id, match_domains in keyword_scan.items()
    ]
    return _CertificateScan(
        known_attacker_domains=known_attacker_domains,
        matched_patterns=matched_patterns,
        keyword_matches=keyword_matches,
        all_api_ids=sorted(matched_patterns.keys()),
    )


def _prepare_certificate(message_str: str) -> _CertificateMessage | None:
    """Parse and validate one certificate message, or return None to skip it."""
    try:
        message = json.loads(message_str)
    except json.JSONDecodeError as e:
        log(f"[!] JSON decode error: {e}")
        return None

    msg_type = message.get("message_type")
    if msg_type != "certificate_update":
        return None

    data = message.get("data", {})
    leaf_cert = data.get("leaf_cert", {})
    all_domains = leaf_cert.get("all_domains", []) or []
    if not all_domains:
        return None

    # Create unique certificate identifier (issuer + serial)
    issuer = (leaf_cert.get("issuer") or {}).get("aggregated") or ""
    cert_id = _certificate_id(leaf_cert)
    if cert_id is None:
        log("[!] Skipping certificate without serial number")
        return None

    sha256 = leaf_cert.get("sha256")
    serial_number = leaf_cert.get("serial_number")
    not_before = leaf_cert.get("not_before")
    certkit_url = _build_certkit_url(sha256, serial_number)

    # Check if already processed
    with state.lock:
        if _certificate_already_alerted(cert_id):
            return None

    # Certificate freshness guard -- do not remove.
    # Some CT logs lag behind or re-emit older certificates, and the
    # in-memory dedup set starts empty after a restart, so stale certs
    # can arrive looking new and fire alerts (seen with month-old
    # certs). Let's Encrypt backdates notBefore by ~1 hour, so
    # MAX_CERT_AGE_SECONDS (2h) clears that plus log lag while still
    # rejecting genuinely old certificates.
    if not isinstance(not_before, (int, float)):
        log(f"[!] Skipping certificate with invalid not_before: {not_before!r}")
        return None
    if time.time() - not_before > MAX_CERT_AGE_SECONDS:
        return None

    # Early-warning candidates are queued off the alert path. No DNS or
    # file I/O happens here.
    early_warning_engine.enqueue_certificate(leaf_cert, all_domains)

    # Update stats
    state.increment_cert_count()

    return _CertificateMessage(
        all_domains=all_domains,
        cert_id=cert_id,
        not_before=not_before,
        certkit_url=certkit_url,
        sha256=sha256,
        serial_number=serial_number,
        issuer=issuer,
    )


def process_message(message_str: str) -> None:
    """Process incoming CT log message from certstream server."""
    try:
        cert = _prepare_certificate(message_str)
        if cert is None:
            return

        # First pass: collect Duo api-IDs, known attacker domains, and keyword matches
        scan = _scan_certificate(cert.all_domains)

        if scan.known_attacker_domains:
            # Auto-generated base-domain certificates (Cloudflare Universal
            # SSL, registrar/CDN parking) for known attacker domains contain
            # only the apex, www., and *. forms — no target subdomain and
            # nothing actionable. Claim the certificate so precert/final and
            # multi-log retransmissions stay silent, then log a single line
            # as a canary: repeated or new-serial appearances indicate a
            # change in attacker behavior worth investigating.
            if is_base_domain_only_cert(cert.all_domains):
                if _claim_certificate(cert.cert_id):
                    log(
                        f"[~] Skipping auto-generated base-domain certificate for"
                        f" known attacker domain: {cert.all_domains[0]}"
                        f" ({len(cert.all_domains)} SAN(s))"
                    )
                return

            first_domain = scan.known_attacker_domains[0]
            _handle_known_attacker(
                first_domain,
                cert.all_domains,
                cert.cert_id,
                cert.not_before,
                cert.certkit_url,
                cert.sha256,
                cert.serial_number,
                api_ids=scan.all_api_ids,
                keyword_matches=scan.keyword_matches,
                issuer=cert.issuer,
            )
        elif scan.matched_patterns:
            # A pattern match can also carry keywords for other organizations
            # (attackers sometimes mix Duo IDs and keywords).
            _handle_pattern_match(
                list(scan.matched_patterns.values())[0],
                cert.all_domains,
                cert.cert_id,
                cert.not_before,
                cert.certkit_url,
                cert.sha256,
                cert.serial_number,
                api_ids=scan.all_api_ids,
                keyword_matches=scan.keyword_matches,
                issuer=cert.issuer,
            )
        elif scan.keyword_matches:
            # Keyword-only matches — one confidence decision and one claim
            # cover every matching target on the certificate.
            _handle_keyword_match(
                cert.all_domains,
                cert.cert_id,
                cert.not_before,
                scan.keyword_matches,
                cert.certkit_url,
                cert.sha256,
                cert.serial_number,
                issuer=cert.issuer,
            )

    except Exception as e:
        log(f"[!] Error in process_message: {e}")
        log(traceback.format_exc())
