"""Delivery of early-warning leads through their own, non-alert channels."""

from __future__ import annotations

from typing import Any

import requests

from . import config
from .console import log
from .early_warning import EarlyWarningRecord, PendingAlert
from .registration_history import parse_registration_time
from .utils import defang_domain

_UNSET = object()

DISCORD_MAX_EMBEDS_PER_MESSAGE = 10
DISCORD_MAX_EMBED_CHARS_PER_MESSAGE = 6000
DISCORD_MAX_TITLE_CHARS = 256
DISCORD_MAX_DESCRIPTION_CHARS = 4096
DISCORD_MAX_FIELD_NAME_CHARS = 256
DISCORD_MAX_FIELD_VALUE_CHARS = 1024
DISCORD_MAX_FOOTER_CHARS = 2048

# Per-field caps keep one record embed comfortably inside the 6,000-character
# message budget alongside its batch header, even with oversized metadata.
_REGISTRAR_CHARS = 256
_TIMESTAMP_CHARS = 128
_HEADER_METADATA_CHARS = 128
_HEADER_FOOTER_CHARS = 256
_RECORD_FOOTER_CHARS = 256
_HASH_FIELD_CHARS = 512

_LIKELY_COLOR = 0xFF0000
_POSSIBLE_COLOR = 0xFFA500


def _cap_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 15:
        return text[:limit]
    return text[: limit - 15] + "... (truncated)"


def _embed_field(
    name: str,
    value: str,
    *,
    inline: bool,
    value_limit: int = DISCORD_MAX_FIELD_VALUE_CHARS,
) -> dict[str, Any]:
    return {
        "name": _cap_text(name, DISCORD_MAX_FIELD_NAME_CHARS),
        "value": _cap_text(value, min(value_limit, DISCORD_MAX_FIELD_VALUE_CHARS)),
        "inline": inline,
    }


def _embed_char_count(embed: dict[str, Any]) -> int:
    total = len(embed.get("title", "")) + len(embed.get("description", ""))
    footer = embed.get("footer")
    if footer is not None:
        total += len(footer.get("text", ""))
    for field in embed.get("fields", []):
        total += len(field.get("name", "")) + len(field.get("value", ""))
    return total


def _format_discord_time(value: str) -> str:
    raw = value.strip()
    if not raw:
        return "Unknown"
    parsed = parse_registration_time(raw)
    if parsed is None:
        return _cap_text(raw, _TIMESTAMP_CHARS)
    unix = int(parsed.dt.timestamp())
    # Date-only values stay dates instead of implying a precise instant.
    qualifier = "R" if parsed.has_time else "d"
    return f"<t:{unix}:{qualifier}>"


def _render_code_list(lines: list[str], omitted: int) -> str:
    body = list(lines)
    if omitted > 0:
        body.append(f"… and {omitted} more")
    return "```\n" + "\n".join(body) + "\n```"


def _format_code_list(items: list[str], limit: int, *, empty: str = "None") -> str:
    if not items:
        return empty
    included: list[str] = []
    for item in items:
        candidate = included + [item]
        omitted = len(items) - len(candidate)
        if len(_render_code_list(candidate, omitted)) <= limit:
            included = candidate
            continue
        if not included:
            omitted_after = len(items) - 1
            tail = f"\n… and {omitted_after} more" if omitted_after else ""
            fixed_chars = len("```\n") + len("\n```") + len(tail)
            available = limit - fixed_chars
            if available <= 15:
                raise ValueError(f"Code-list limit too small: {limit}")
            included = [_cap_text(item, available)]
        break
    return _render_code_list(included, len(items) - len(included))


def _level_presentation(level: str) -> tuple[str, str, int]:
    if level == "LIKELY":
        return (
            "🚨 Likely attacker domain (known IP)",
            "At least one domain in this batch resolved to a known attacker IP.",
            _LIKELY_COLOR,
        )
    if level == "POSSIBLE":
        return (
            "⚠️ Possible attacker domain",
            "No domain in this batch resolved to a known attacker IP.",
            _POSSIBLE_COLOR,
        )
    raise ValueError(f"Unknown early-warning alert level: {level!r}")


def _title(level: str) -> str:
    return _level_presentation(level)[0]


def _format_markdown_time(value: str) -> str:
    raw = value.strip()
    if not raw:
        return "Unknown"
    parsed = parse_registration_time(raw)
    if parsed is None:
        return raw
    if parsed.has_time:
        return parsed.dt.strftime("%Y-%m-%d %H:%M UTC")
    return parsed.dt.strftime("%Y-%m-%d")


def _inline_code_list(items: list[str]) -> str:
    return ", ".join(f"`{item}`" for item in items)


def _build_markdown_record(record: EarlyWarningRecord) -> str:
    icon = "🚨" if record.matched_ips else "🌐"
    lines = [
        f"### {icon} {defang_domain(record.domain)}",
        "",
        f"**Registrar:** {record.registrar or 'Unknown'}",
        f"**Registered:** {_format_markdown_time(record.reg_date)}",
        f"**Certificate issued:** {_format_markdown_time(record.cert_not_before)}",
    ]
    if record.matched_ips:
        lines.extend(
            [
                "",
                f"**🧨 Known attacker IP match:** {_inline_code_list(record.matched_ips)}",
            ]
        )

    lines.append("")
    if record.nameservers_list:
        lines.extend(["**Nameservers:**", "```", *record.nameservers_list, "```"])
    else:
        lines.append("**Nameservers:** None")

    lines.append("")
    if record.all_ips:
        lines.append(f"**Resolved IPs:** {_inline_code_list(record.all_ips)}")
    else:
        lines.append("**Resolved IPs:** None")

    lines.append("")
    if record.sha256:
        lines.extend(["**Certificate SHA-256:**", "```", record.sha256, "```"])
    else:
        lines.append("**Certificate SHA-256:** Unknown")
    return "\n".join(lines)


def build_early_warning_message(alert: PendingAlert) -> str:
    """Render one batch for Apprise as Markdown."""
    records = sorted(alert.records, key=lambda record: record.domain)
    if not records:
        raise ValueError("Cannot build early-warning message without records")
    profile = records[0].profile or "Unknown"
    batch_id = alert.batch_id or "Unknown"
    header = f"**Profile:** `{profile}` · **Batch:** `{batch_id}` · **Domains:** {len(records)}"
    blocks = [header]
    blocks.extend(_build_markdown_record(record) for record in records)
    return "\n\n---\n\n".join(blocks)


def _build_batch_header_embed(
    alert: PendingAlert,
    records: list[EarlyWarningRecord],
    *,
    page: int,
    pages: int,
) -> dict[str, Any]:
    title, description, color = _level_presentation(alert.level)
    profile = records[0].profile or "Unknown"
    batch_id = alert.batch_id or "Unknown"
    return {
        "title": _cap_text(title, DISCORD_MAX_TITLE_CHARS),
        "description": _cap_text(description, DISCORD_MAX_DESCRIPTION_CHARS),
        "color": color,
        "fields": [
            _embed_field("Profile", profile, inline=True, value_limit=_HEADER_METADATA_CHARS),
            _embed_field("Batch", batch_id, inline=True, value_limit=_HEADER_METADATA_CHARS),
            _embed_field("Domains", str(len(records)), inline=True),
        ],
        "footer": {
            "text": _cap_text(
                f"Early warning • Page {page} of {pages}",
                _HEADER_FOOTER_CHARS,
            )
        },
    }


def _build_record_embed(record: EarlyWarningRecord) -> dict[str, Any]:
    fields = [
        _embed_field(
            "Registrar",
            record.registrar or "Unknown",
            inline=True,
            value_limit=_REGISTRAR_CHARS,
        ),
        _embed_field(
            "Registered",
            _format_discord_time(record.reg_date),
            inline=True,
            value_limit=_TIMESTAMP_CHARS,
        ),
        _embed_field(
            "Certificate issued",
            _format_discord_time(record.cert_not_before),
            inline=True,
            value_limit=_TIMESTAMP_CHARS,
        ),
    ]
    if record.matched_ips:
        fields.append(
            _embed_field(
                "🧨 Known attacker IP match",
                _format_code_list(record.matched_ips, DISCORD_MAX_FIELD_VALUE_CHARS),
                inline=False,
            )
        )
    fields.extend(
        [
            _embed_field(
                "Nameservers",
                _format_code_list(record.nameservers_list, DISCORD_MAX_FIELD_VALUE_CHARS),
                inline=False,
            ),
            _embed_field(
                "Resolved IPs",
                _format_code_list(record.all_ips, DISCORD_MAX_FIELD_VALUE_CHARS),
                inline=False,
            ),
            _embed_field(
                "Certificate SHA-256",
                _format_code_list(
                    [record.sha256] if record.sha256 else [],
                    _HASH_FIELD_CHARS,
                    empty="Unknown",
                ),
                inline=False,
            ),
        ]
    )
    profile = record.profile or "Unknown"
    batch_id = record.batch_id or "Unknown"
    return {
        "title": _cap_text(
            f"🌐 {defang_domain(record.domain)}",
            DISCORD_MAX_TITLE_CHARS,
        ),
        "color": _LIKELY_COLOR if record.matched_ips else _POSSIBLE_COLOR,
        "fields": fields,
        "footer": {
            "text": _cap_text(
                f"Profile {profile} • Batch {batch_id}",
                _RECORD_FOOTER_CHARS,
            )
        },
    }


def build_early_warning_discord_payloads(alert: PendingAlert) -> list[dict[str, Any]]:
    """Build Discord webhook payloads, paging domains without splitting records."""
    records = sorted(alert.records, key=lambda record: record.domain)
    if not records:
        raise ValueError("Cannot build early-warning Discord payloads without records")

    record_embeds = [_build_record_embed(record) for record in records]

    # Reserve header space using the widest page label this batch could need.
    max_pages = len(records)
    max_header_chars = _embed_char_count(
        _build_batch_header_embed(alert, records, page=max_pages, pages=max_pages)
    )
    record_budget = DISCORD_MAX_EMBED_CHARS_PER_MESSAGE - max_header_chars

    pages: list[list[dict[str, Any]]] = []
    current_page: list[dict[str, Any]] = []
    current_chars = 0
    for embed in record_embeds:
        embed_chars = _embed_char_count(embed)
        if embed_chars > record_budget:
            raise ValueError("Early-warning record embed exceeds Discord message budget")
        if current_page and (
            len(current_page) >= DISCORD_MAX_EMBEDS_PER_MESSAGE - 1
            or current_chars + embed_chars > record_budget
        ):
            pages.append(current_page)
            current_page = []
            current_chars = 0
        current_page.append(embed)
        current_chars += embed_chars
    pages.append(current_page)

    payloads: list[dict[str, Any]] = []
    for page_number, page_embeds in enumerate(pages, 1):
        embeds = [
            _build_batch_header_embed(
                alert,
                records,
                page=page_number,
                pages=len(pages),
            ),
            *page_embeds,
        ]
        if (
            len(embeds) > DISCORD_MAX_EMBEDS_PER_MESSAGE
            or sum(_embed_char_count(embed) for embed in embeds)
            > DISCORD_MAX_EMBED_CHARS_PER_MESSAGE
        ):
            raise RuntimeError("Early-warning Discord payload exceeds platform limits")
        payloads.append({"embeds": embeds})
    return payloads


def send_early_discord(payload: dict[str, Any], webhook_url: str) -> bool:
    try:
        response = requests.post(webhook_url, json=payload, timeout=10)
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
        return bool(
            apobj.notify(
                title=title,
                body=message,
                body_format=apprise.NotifyFormat.MARKDOWN,
            )
        )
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
        for payload in build_early_warning_discord_payloads(alert):
            if not send_early_discord(payload, discord):
                sent = False
    if urls:
        if not send_early_apprise(build_early_warning_message(alert), _title(alert.level), urls):
            sent = False
    return sent
