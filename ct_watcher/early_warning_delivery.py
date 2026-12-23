"""Delivery of early-warning leads through their own, non-alert channels."""

from __future__ import annotations

import requests

from . import config
from .console import log
from .early_warning import PendingAlert
from .utils import defang_domain

_UNSET = object()
DISCORD_MESSAGE_LIMIT = 2000


def _title(level: str) -> str:
    if level == "LIKELY":
        return "Likely attacker domain (known IP)"
    return "Possible attacker domain"


def _header(alert: PendingAlert, records) -> str:
    return "\n".join(
        [
            _title(alert.level),
            f"Profile: {records[0].profile if records else 'unknown'}",
            f"Batch: {alert.batch_id}",
        ]
    )


def _record_block(record) -> str:
    lines = [
        f"Domain: {defang_domain(record.domain)}",
        f"  Registered: {record.reg_date or 'registration unknown'}",
        f"  Registrar: {record.registrar or 'registration unknown'}",
        f"  Nameservers: {', '.join(record.nameservers_list) or 'none'}",
        f"  Resolved IPs: {', '.join(record.all_ips) or 'none'}",
        f"  Certificate time: {record.cert_not_before or 'unknown'}",
        f"  SHA-256: {record.sha256 or 'unknown'}",
    ]
    if record.matched_ips:
        lines.append(f"  Matches known attacker IP: {', '.join(record.matched_ips)}")
    return "\n".join(lines)


def build_early_warning_message(alert: PendingAlert) -> str:
    """Render one batch for Discord/Apprise as plain text."""
    records = sorted(alert.records, key=lambda record: record.domain)
    blocks = [_header(alert, records)]
    blocks.extend(_record_block(record) for record in records)
    return "\n\n".join(blocks)


def build_early_warning_chunks(
    alert: PendingAlert, limit: int = DISCORD_MESSAGE_LIMIT
) -> list[str]:
    """Split a batch into messages without splitting a domain block."""
    records = sorted(alert.records, key=lambda record: record.domain)
    blocks = [_header(alert, records)]
    blocks.extend(_record_block(record) for record in records)
    chunks: list[str] = []
    current = ""
    for block in blocks:
        candidate = f"{current}\n\n{block}" if current else block
        if current and len(candidate) > limit:
            chunks.append(current)
            current = block
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def send_early_discord(message: str, webhook_url: str) -> bool:
    try:
        response = requests.post(webhook_url, json={"content": message}, timeout=10)
        if response.status_code >= 300:
            log(f"[!] Early-warning Discord webhook error {response.status_code}: {response.text}")
            return False
        return True
    except requests.exceptions.RequestException as e:
        log(f"[!] Early-warning Discord webhook failed: {e}")
        return False


def send_early_apprise(message: str, title: str, urls: list[str]) -> bool:
    import apprise

    apobj = apprise.Apprise()
    for url in urls:
        apobj.add(url)
    try:
        return bool(apobj.notify(title=title, body=message, body_format=apprise.NotifyFormat.TEXT))
    except Exception as e:
        log(f"[!] Early-warning Apprise notification failed: {e}")
        return False


def dispatch_early_warning(
    alert: PendingAlert,
    *,
    discord_url: object = _UNSET,
    apprise_urls: object = _UNSET,
) -> bool:
    """Send through only the early-warning settings. Returns True if a send succeeded."""
    if discord_url is _UNSET:
        discord_url = config.DISCORD_WEBHOOK_EARLY
    if apprise_urls is _UNSET:
        apprise_urls = config.APPRISE_URLS_EARLY

    discord = (discord_url or "").strip()
    urls = [u.strip() for u in (apprise_urls or "").split(",") if u.strip()]
    if not discord and not urls:
        return False

    sent = True
    if discord:
        for chunk in build_early_warning_chunks(alert):
            if not send_early_discord(chunk, discord):
                sent = False
    if urls:
        if not send_early_apprise(build_early_warning_message(alert), _title(alert.level), urls):
            sent = False
    return sent
