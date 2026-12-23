"""Delivery of early-warning leads through their own, non-alert channels."""

from __future__ import annotations

import requests

from . import config
from .console import log
from .early_warning import PendingAlert
from .utils import defang_domain

_UNSET = object()


def _title(level: str) -> str:
    if level == "LIKELY":
        return "Likely attacker domain (known IP)"
    return "Possible attacker domain"


def build_early_warning_message(alert: PendingAlert) -> str:
    """Render one batch for Discord/Apprise as plain text."""
    records = sorted(alert.records, key=lambda record: record.domain)
    domains = [record.domain for record in records]
    lines = [
        _title(alert.level),
        f"Profile: {records[0].profile if records else 'unknown'}",
        f"Batch: {alert.batch_id}",
        "",
    ]
    for record in records:
        others = [domain for domain in domains if domain != record.domain]
        lines.extend(
            [
                f"Domain: {defang_domain(record.domain)}",
                f"  Registered: {record.reg_date or 'registration unknown'}",
                f"  Registrar: {record.registrar or 'registration unknown'}",
                f"  Nameservers: {', '.join(record.nameservers_list) or 'none'}",
                f"  Resolved IPs: {', '.join(record.all_ips) or 'none'}",
                f"  Certificate time: {record.cert_not_before or 'unknown'}",
                f"  SHA-256: {record.sha256 or 'unknown'}",
            ]
        )
        if record.matched_ips:
            lines.append(f"  Matches known attacker IP: {', '.join(record.matched_ips)}")
        if others:
            lines.append(
                "  Other domains in batch: " + ", ".join(defang_domain(domain) for domain in others)
            )
        lines.append("")
    return "\n".join(lines).rstrip()


def send_early_discord(message: str, webhook_url: str) -> None:
    try:
        response = requests.post(webhook_url, json={"content": message}, timeout=10)
        if response.status_code >= 300:
            log(f"[!] Early-warning Discord webhook error {response.status_code}: {response.text}")
    except requests.exceptions.RequestException as e:
        log(f"[!] Early-warning Discord webhook failed: {e}")


def send_early_apprise(message: str, title: str, urls: list[str]) -> None:
    import apprise

    apobj = apprise.Apprise()
    for url in urls:
        apobj.add(url)
    try:
        apobj.notify(title=title, body=message, body_format=apprise.NotifyFormat.TEXT)
    except Exception as e:
        log(f"[!] Early-warning Apprise notification failed: {e}")


def dispatch_early_warning(
    alert: PendingAlert,
    *,
    discord_url: object = _UNSET,
    apprise_urls: object = _UNSET,
) -> bool:
    """Send through only the early-warning settings. Returns True if any was used."""
    if discord_url is _UNSET:
        discord_url = config.DISCORD_WEBHOOK_EARLY
    if apprise_urls is _UNSET:
        apprise_urls = config.APPRISE_URLS_EARLY

    discord = (discord_url or "").strip()
    urls = [u.strip() for u in (apprise_urls or "").split(",") if u.strip()]
    if not discord and not urls:
        return False

    message = build_early_warning_message(alert)
    if discord:
        send_early_discord(message, discord)
    if urls:
        send_early_apprise(message, _title(alert.level), urls)
    return True
