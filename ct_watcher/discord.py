"""Discord alerting for CT Watcher."""

import time
from datetime import datetime, timezone
import re
import requests
from typing import List, Dict, Any, Optional, Tuple
from urllib.parse import quote, urlencode

from .config import DISCORD_WEBHOOK, EMAIL_ENABLED, EMAIL_SUBJECT
from .models import CAMPAIGN_SUBDOMAIN_METHOD, AlertInfo
from .state import state
from .utils import (
    defang_domain,
    calculate_freshness,
    format_duo_check_lines,
    format_duo_ids,
    format_duo_lookup_lines,
    format_fuzzy_attribution,
    ids_for_target,
    possible_target_label,
)
from .console import log


# Discord embed hard limits
DISCORD_MAX_EMBED_TOTAL = 6000
DISCORD_MAX_TITLE = 256
DISCORD_MAX_DESCRIPTION = 4096
DISCORD_MAX_FIELD_NAME = 256
DISCORD_MAX_FIELD_VALUE = 1024
DISCORD_MAX_FIELDS = 25
DISCORD_MAX_FOOTER_TEXT = 2048

# Keep a small safety margin to avoid edge-case payload rejection
DISCORD_SAFE_EMBED_TOTAL = 5600

# Maximum length for a mailto URL so that the full "[Email threat intel](url)"
# markdown string stays within DISCORD_MAX_FIELD_VALUE (1024 chars).
# "[Email threat intel](" is 21 chars, ")" is 1 char → 1024 - 22 = 1002, use 1000 for safety.
MAILTO_URL_MAX = 1000

# Twitter character limit for intent text
TWITTER_TEXT_LIMIT = 280


def _ids_for_target(alert: AlertInfo, target_info: Optional[Dict[str, str]]) -> Optional[List[str]]:
    """Get api_ids belonging to the given target (by email), or all if no target."""
    if not alert.api_ids:
        return None
    target_email = target_info.get("email") if target_info else None
    ids = ids_for_target(alert.api_ids, target_email, state.target_mapping)
    return ids if ids else None


def generate_mailto_link(
    target_info: Optional[Dict[str, str]],
    domain: str,
    all_domains: List[str],
    non_cdn_ips: Optional[List[str]] = None,
    api_ids: Optional[List[str]] = None,
) -> Tuple[str, int]:
    """Generate a mailto link with pre-filled threat intel email.

    Returns a (url, omitted_count) tuple. omitted_count > 0 means the domain
    list was trimmed to keep the URL within MAILTO_URL_MAX chars so that the
    Discord field value ``[Email threat intel](url)`` never exceeds the 1024-char
    field limit and produces a working (non-truncated) link.

    The ``{IDENTIFIER}`` block is stripped from the template to save
    space — mailto links are for manual sends where the operator can
    add attribution themselves.
    """
    # Determine recipient email and org name
    if target_info:
        to_email = target_info["email"]
        org_name = target_info["name"]
    else:
        to_email = "INSERT_TARGET_EMAIL"
        org_name = "INSERT_ORG_NAME"

    # Build subject (fixed, not trimmed)
    subject = EMAIL_SUBJECT.replace("{TARGET_NAME}", org_name)

    # Use the Discord-specific override when present; otherwise fall back to
    # the current standard email template.
    template = state.discord_email_template
    if template is None:
        template = state.email_template

    # Strip {IDENTIFIER} line and surrounding whitespace to make room for
    # more IOC domains before hitting the 1000-char mailto limit.
    template = re.sub(r"\n*\{IDENTIFIER\}\s*", "", template)

    iocs_placeholder = "{IOCS_LIST}"
    if iocs_placeholder in template:
        template_before, template_after = template.split(iocs_placeholder, 1)
    else:
        template_before, template_after = template, ""

    # Build the fixed prefix of the URL (everything before the IOC list)
    url_prefix = f"mailto:{to_email}?subject={quote(subject)}&body={quote(template_before)}"

    # Add non-CDN IPs section (fixed, added after domains)
    ip_section = ""
    if non_cdn_ips:
        ip_section = "\r\n\r\nIP Addresses:\r\n"
        ip_section += "\r\n".join(non_cdn_ips[:20])
        if len(non_cdn_ips) > 20:
            ip_section += f"\r\n... and {len(non_cdn_ips) - 20} more IPs"

    url_suffix = quote(ip_section + template_after)

    # Incrementally add domains until the next one would push the URL over MAILTO_URL_MAX
    defanged = [defang_domain(d) for d in all_domains]
    included: List[str] = []
    for d in defanged:
        candidate_iocs = "\r\n".join(included + [d])
        candidate_url = url_prefix + quote(candidate_iocs) + url_suffix
        if len(candidate_url) > MAILTO_URL_MAX:
            break
        included.append(d)

    omitted_count = len(all_domains) - len(included)

    # Build final IOC string — no suffix; full list is visible in the Discord embed
    iocs_list = "\r\n".join(included)

    body = template_before + iocs_list + ip_section + template_after
    mailto_url = f"mailto:{to_email}?subject={quote(subject)}&body={quote(body)}"

    return mailto_url, omitted_count


def _is_namecheap_registrar(registrar: Optional[str]) -> bool:
    """Return True if registrar appears to be Namecheap."""
    return bool(registrar and "namecheap" in registrar.lower())


def _cap_text(text: str, limit: int) -> str:
    """Cap text to a max length with truncation suffix."""
    if len(text) <= limit:
        return text
    if limit <= 15:
        return text[:limit]
    return text[: limit - 15] + "... (truncated)"


def _estimate_embed_chars(embed: Dict[str, Any]) -> int:
    """Approximate total character count for a Discord embed."""
    total = 0
    total += len(str(embed.get("title", "")))
    total += len(str(embed.get("description", "")))
    total += len(str(embed.get("url", "")))

    author = embed.get("author")
    if isinstance(author, dict):
        total += len(str(author.get("name", "")))

    footer = embed.get("footer")
    if isinstance(footer, dict):
        total += len(str(footer.get("text", "")))

    for field in embed.get("fields", []):
        total += len(str(field.get("name", "")))
        total += len(str(field.get("value", "")))

    return total


def _sanitize_embed(embed: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure embed fits Discord limits; only reduce if needed."""
    embed["title"] = _cap_text(str(embed.get("title", "")), DISCORD_MAX_TITLE)
    if "description" in embed:
        embed["description"] = _cap_text(str(embed.get("description", "")), DISCORD_MAX_DESCRIPTION)

    footer = embed.get("footer")
    if isinstance(footer, dict) and "text" in footer:
        footer["text"] = _cap_text(str(footer.get("text", "")), DISCORD_MAX_FOOTER_TEXT)

    fields = embed.get("fields", [])[:DISCORD_MAX_FIELDS]
    for field in fields:
        field["name"] = _cap_text(str(field.get("name", "")), DISCORD_MAX_FIELD_NAME)
        field["value"] = _cap_text(str(field.get("value", "")), DISCORD_MAX_FIELD_VALUE)
    embed["fields"] = fields

    # If still too large, drop optional fields first, then minimally truncate
    if _estimate_embed_chars(embed) > DISCORD_SAFE_EMBED_TOTAL:
        optional_field_names = {
            "Nameservers",
            "🌐 IP Addresses",
            "All Domains in Certificate",
            "Cloudflare Nameservers",
            "Non-CDN IPs",
            "⚠️ CDN Warning",
            "🐦 Tweet @Namecheap",
        }
        embed["fields"] = [
            f for f in embed.get("fields", []) if f.get("name") not in optional_field_names
        ]

    if _estimate_embed_chars(embed) > DISCORD_SAFE_EMBED_TOTAL:
        for field in embed.get("fields", []):
            field["value"] = _cap_text(str(field.get("value", "")), 512)
            if _estimate_embed_chars(embed) <= DISCORD_SAFE_EMBED_TOTAL:
                break

    return embed


def _build_namecheap_tweet_link(all_domains: List[str]) -> str:
    """Build Twitter/X intent link with defanged domains only."""
    intro = (
        "@Namecheap I have identified phishing infrastructure being setup "
        "to attack universities at the following domain:"
    )

    defanged_domains = [defang_domain(d) for d in all_domains]
    chosen_domains: List[str] = []

    for d in defanged_domains:
        candidate = intro + "\n" + "\n".join(chosen_domains + [d])
        if len(candidate) <= TWITTER_TEXT_LIMIT:
            chosen_domains.append(d)
        else:
            break

    if not chosen_domains and defanged_domains:
        # Keep at least one IOC even if very long.
        remaining = TWITTER_TEXT_LIMIT - len(intro) - 1
        first = defanged_domains[0][: max(0, remaining)]
        chosen_domains = [first]

    tweet_text = intro
    if chosen_domains:
        tweet_text += "\n" + "\n".join(chosen_domains)

    if len(chosen_domains) < len(defanged_domains):
        omitted = len(defanged_domains) - len(chosen_domains)
        suffix = f"\n+{omitted} more"
        if len(tweet_text) + len(suffix) <= TWITTER_TEXT_LIMIT:
            tweet_text += suffix

    return f"https://twitter.com/intent/tweet?{urlencode({'text': tweet_text})}"


def build_embed(
    alert: AlertInfo,
    mailto_link: Optional[str] = None,
) -> Dict[str, Any]:
    """Build Discord embed for alert."""

    # Look up target info: prefer alert's target_info, fallback to any known ID in api_ids
    target_info = alert.target_info
    if target_info is None and alert.api_ids:
        for aid in alert.api_ids:
            if aid in state.target_mapping:
                target_info = state.target_mapping[aid]
                break

    # Calculate certificate freshness using Discord relative timestamp
    freshness_str = calculate_freshness(alert.not_before, fmt="discord")

    # Defang domains and format as code block
    defanged_domains = [defang_domain(d) for d in alert.all_domains]
    domains_block = "\n".join(defanged_domains[:50])
    if len(alert.all_domains) > 50:
        domains_block += f"\n... and {len(alert.all_domains) - 50} more"

    # Build embed
    initial_fields = [
        {
            "name": "Matched Domain",
            "value": f"`{defang_domain(alert.domain)}`",
            "inline": False,
        },
        {"name": "Certificate Freshness", "value": freshness_str, "inline": True},
        {"name": "Domain Count", "value": str(len(alert.all_domains)), "inline": True},
        {
            "name": "Registrar",
            "value": alert.registrar if alert.registrar else "Unknown",
            "inline": True,
        },
    ]
    if alert.certkit_url:
        initial_fields.append(
            {
                "name": "🔗 CertKit",
                "value": f"[View on CertKit]({alert.certkit_url})",
                "inline": True,
            }
        )
    embed = {
        "title": "🚨 Certificate Transparency Alert"
        if alert.is_known_attacker
        else "⚠️ Potential Target Match",
        "color": 0xFF0000 if alert.is_known_attacker else 0xFFA500,
        "fields": initial_fields,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
    }

    # Add domain registration date field
    if alert.reg_date:
        try:
            reg_dt = datetime.fromisoformat(alert.reg_date)
            if reg_dt.tzinfo is None:
                reg_dt = reg_dt.replace(tzinfo=timezone.utc)
            reg_date_display = f"<t:{int(reg_dt.timestamp())}:R>"
        except Exception:
            reg_date_display = alert.reg_date
        embed["fields"].append(
            {"name": "📅 Domain Registered", "value": reg_date_display, "inline": True}
        )
    else:
        embed["fields"].append(
            {
                "name": "📅 Domain Registered",
                "value": "Unknown (RDAP unavailable)",
                "inline": True,
            }
        )

    if alert.reregistered:
        embed["fields"].append(
            {
                "name": "⚠️ Re-registration",
                "value": "registered again since it was listed",
                "inline": False,
            }
        )

    # Add nameserver information
    if alert.nameservers_list is not None:
        cloudflare_status = "✅ Yes" if alert.is_cloudflare else "❌ No"
        ns_list = alert.nameservers_list
        nameservers_str = "\n".join(ns_list) if ns_list else "Unable to retrieve"

        embed["fields"].append(
            {
                "name": "Cloudflare Nameservers",
                "value": cloudflare_status,
                "inline": True,
            }
        )
        embed["fields"].append(
            {
                "name": "Nameservers",
                "value": f"```\n{nameservers_str}\n```" if ns_list else "Unable to retrieve",
                "inline": False,
            }
        )

    # Add target information if available
    if target_info:
        embed["fields"].insert(
            1,
            {
                "name": "🎯 Target Organization",
                "value": f"**{target_info['name']}**\nContact: {target_info['email']}",
                "inline": False,
            },
        )
        embed["color"] = 0xFF0000

    if alert.fuzzy_attribution:
        fuzzy = alert.fuzzy_attribution
        evidence_text = format_fuzzy_attribution(fuzzy)
        if fuzzy.confidence == "medium":
            field_name = possible_target_label()
            target = fuzzy.target_info
            field_value = f"**{target['name']}**\nContact: {target['email']}\n{evidence_text}"
            insert_at = 1
        else:
            field_name = (
                "🧭 Campaign Subdomain Attribution"
                if fuzzy.method == CAMPAIGN_SUBDOMAIN_METHOD
                else "🔎 Fuzzy Attribution"
            )
            field_value = evidence_text
            insert_at = 2 if target_info else 1
        embed["fields"].insert(
            insert_at,
            {
                "name": field_name,
                "value": _cap_text(field_value, DISCORD_MAX_FIELD_VALUE),
                "inline": False,
            },
        )

    if len(alert.keyword_matches) == 1:
        match = alert.keyword_matches[0]
        if match.matched_keywords:
            embed["fields"].append(
                {
                    "name": "📋 Matched keyword(s)",
                    "value": ", ".join(f"`{k}`" for k in match.matched_keywords),
                    "inline": False,
                }
            )
        if match.match_domains:
            embed["fields"].append(
                {
                    "name": "🌐 Matching Domains",
                    "value": "\n".join(match.match_domains[:20]),
                    "inline": False,
                }
            )
    elif alert.keyword_matches:
        target_blocks = []
        for match in alert.keyword_matches:
            target = match.target_info
            lines = [f"**{target['name']}** — {target['email']}"]
            if match.matched_keywords:
                lines.append("Keywords: " + ", ".join(f"`{k}`" for k in match.matched_keywords))
            if match.match_domains:
                domain_lines = "\n".join(match.match_domains[:20])
                lines.append(f"Domains:\n{domain_lines}")
            target_blocks.append("\n".join(lines))
        embed["fields"].append(
            {
                "name": "📋 Keyword Targets",
                "value": _cap_text("\n\n".join(target_blocks), DISCORD_MAX_FIELD_VALUE),
                "inline": False,
            }
        )
    if alert.api_ids:
        duo_str, targets_str = format_duo_ids(alert.api_ids, state.target_mapping, alert.duo_checks)
        if targets_str is not None:
            embed["fields"].append(
                {
                    "name": "🔑 Duo IDs",
                    "value": duo_str,
                    "inline": False,
                }
            )
            embed["fields"].append(
                {
                    "name": "🎯 Targets",
                    "value": targets_str,
                    "inline": False,
                }
            )
        else:
            embed["fields"].append(
                {
                    "name": "🔑 Duo ID",
                    "value": duo_str,
                    "inline": False,
                }
            )

        duo_check_lines = format_duo_check_lines(alert.api_ids, alert.duo_checks)
        if duo_check_lines:
            embed["fields"].append(
                {
                    "name": "🔎 Duo Hostname Check",
                    "value": duo_check_lines,
                    "inline": False,
                }
            )

        duo_lookup_lines = format_duo_lookup_lines(alert.unknown_duo_ids, alert.duo_checks)
        if duo_lookup_lines:
            embed["fields"].append(
                {
                    "name": "🔎 Similarweb — Unknown Valid Duo",
                    "value": duo_lookup_lines,
                    "inline": False,
                }
            )

    # Add alert type indicator
    if alert.is_known_attacker:
        embed["description"] = "⚠️ **KNOWN ATTACKER DOMAIN DETECTED**"

    # Add IP address information
    if alert.all_ips:
        ip_lines = []
        for ip in alert.all_ips[:10]:
            if alert.non_cdn_ips and ip in alert.non_cdn_ips:
                ip_lines.append(f"{ip} (non-cdn)")
            else:
                ip_lines.append(f"{ip} (cdn)")

        ip_block = "\n".join(ip_lines)
        if len(alert.all_ips) > 10:
            ip_block += f"\n... and {len(alert.all_ips) - 10} more"

        embed["fields"].append(
            {
                "name": "🌐 IP Addresses",
                "value": f"```\n{ip_block}\n```",
                "inline": False,
            }
        )

        if alert.non_cdn_ips:
            embed["fields"].append(
                {
                    "name": "Non-CDN IPs",
                    "value": f"`{len(alert.non_cdn_ips)}` of `{len(alert.all_ips)}` resolved IPs",
                    "inline": True,
                }
            )
        else:
            embed["fields"].append(
                {
                    "name": "⚠️ CDN Warning",
                    "value": "All IPs are CDN - do not block!",
                    "inline": True,
                }
            )

    if alert.confirmed_attacker_ip_matches:
        matched_ips = "\n".join(alert.confirmed_attacker_ip_matches[:20])
        if len(alert.confirmed_attacker_ip_matches) > 20:
            matched_ips += f"\n... and {len(alert.confirmed_attacker_ip_matches) - 20} more"
        embed["fields"].append(
            {
                "name": "🧨 Confirmed Attacker IP Match",
                "value": f"```\n{matched_ips}\n```",
                "inline": False,
            }
        )

    # Add all domains in code block
    embed["fields"].append(
        {
            "name": "All Domains in Certificate",
            "value": f"```\n{domains_block}\n```",
            "inline": False,
        }
    )

    if EMAIL_ENABLED and alert.email_status_details:
        embed["fields"].append(
            {
                "name": "Email Status",
                "value": alert.email_status_details,
                "inline": False,
            }
        )

    # Add actions. Email and tweet links get separate fields to avoid 1024-char truncation.
    if EMAIL_ENABLED:
        if alert.email_status_state == "sent":
            embed["fields"].append(
                {
                    "name": "📣 Actions",
                    "value": "✅ Email sent automatically",
                    "inline": False,
                }
            )
        else:
            # Use pre-computed mailto_link if provided by send_discord_alert, else generate inline
            primary_ids = _ids_for_target(alert, target_info)
            link = (
                mailto_link
                if mailto_link is not None
                else generate_mailto_link(
                    target_info,
                    alert.domain,
                    alert.all_domains,
                    alert.non_cdn_ips,
                    primary_ids,
                )[0]
            )
            embed["fields"].append(
                {
                    "name": "📣 Actions",
                    "value": f"[Email threat intel]({link})",
                    "inline": False,
                }
            )
    if _is_namecheap_registrar(alert.registrar):
        tweet_link = _build_namecheap_tweet_link(alert.all_domains)
        embed["fields"].append(
            {
                "name": "🐦 Tweet @Namecheap",
                "value": f"[Tweet to @Namecheap]({tweet_link})",
                "inline": False,
            }
        )

    return _sanitize_embed(embed)


def _build_minimal_embed(alert: AlertInfo) -> Dict[str, Any]:
    """Build a compact fallback embed when Discord rejects the full payload."""
    freshness = calculate_freshness(alert.not_before, fmt="discord")

    fields = [
        {
            "name": "Matched Domain",
            "value": f"`{defang_domain(alert.domain)}`",
            "inline": False,
        },
        {"name": "Domain Count", "value": str(len(alert.all_domains)), "inline": True},
        {"name": "Registrar", "value": alert.registrar or "Unknown", "inline": True},
        {"name": "Certificate Freshness", "value": freshness, "inline": True},
    ]
    if alert.reg_date:
        try:
            reg_dt = datetime.fromisoformat(alert.reg_date)
            if reg_dt.tzinfo is None:
                reg_dt = reg_dt.replace(tzinfo=timezone.utc)
            reg_value = f"<t:{int(reg_dt.timestamp())}:R>"
        except Exception:
            reg_value = alert.reg_date
        fields.append({"name": "📅 Domain Registered", "value": reg_value, "inline": True})
    if alert.reregistered:
        fields.append(
            {
                "name": "⚠️ Re-registration",
                "value": "registered again since it was listed",
                "inline": False,
            }
        )
    if alert.confirmed_attacker_ip_matches:
        fields.append(
            {
                "name": "🧨 Confirmed Attacker IP Match",
                "value": ", ".join(alert.confirmed_attacker_ip_matches[:5]),
                "inline": False,
            }
        )

    if EMAIL_ENABLED:
        minimal_mailto, _ = generate_mailto_link(
            None,
            alert.domain,
            alert.all_domains,
            None,
            alert.api_ids or None,
        )
        fields.append(
            {
                "name": "📣 Actions",
                "value": f"[Email threat intel]({minimal_mailto})",
                "inline": False,
            }
        )
    if _is_namecheap_registrar(alert.registrar):
        tweet_link = _build_namecheap_tweet_link(alert.all_domains)
        fields.append(
            {
                "name": "🐦 Tweet @Namecheap",
                "value": f"[Tweet to @Namecheap]({tweet_link})",
                "inline": False,
            }
        )

    minimal = {
        "title": "⚠️ CT Alert (Compact)",
        "color": 0xFF0000,
        "fields": fields,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
    }
    return _sanitize_embed(minimal)


def send_discord_alert(
    alert: AlertInfo,
    extra_webhook_url: Optional[str] = None,
) -> None:
    """Send alert to Discord webhook."""
    webhook_url = DISCORD_WEBHOOK
    if not webhook_url:
        log("[!] Discord webhook URL not set; cannot send alert.")
        return

    # Pre-compute mailto so we know whether trimming occurred before building the embed.
    mailto_url: Optional[str] = None
    omitted_count = 0
    if EMAIL_ENABLED and alert.email_status_state != "sent":
        mailto_ids = _ids_for_target(alert, alert.target_info)
        mailto_url, omitted_count = generate_mailto_link(
            target_info=alert.target_info,
            domain=alert.domain,
            all_domains=alert.all_domains,
            non_cdn_ips=alert.non_cdn_ips,
            api_ids=mailto_ids,
        )

    embed = build_embed(alert, mailto_link=mailto_url)

    payload: Dict[str, Any] = {"embeds": [embed]}

    try:
        resp = requests.post(webhook_url, json=payload, timeout=10)
        if resp.status_code >= 300:
            log(f"[!] Discord webhook error {resp.status_code}: {resp.text}")
            if resp.status_code == 400:
                minimal_embed = _build_minimal_embed(alert)
                minimal_payload: Dict[str, Any] = {"embeds": [minimal_embed]}
                retry_resp = requests.post(webhook_url, json=minimal_payload, timeout=10)
                if retry_resp.status_code >= 300:
                    log(
                        f"[!] Discord fallback webhook error"
                        f" {retry_resp.status_code}: {retry_resp.text}"
                    )
        else:
            if omitted_count > 0:
                defanged_all = [defang_domain(d) for d in alert.all_domains]
                ioc_lines = "\n".join(defanged_all)
                followup_content = (
                    f"📋 **Full IOC list** (mailto trimmed — {omitted_count} domain(s) omitted):\n"
                    f"```\n{ioc_lines}\n```"
                )
                if len(followup_content) > 2000:
                    followup_content = followup_content[:1985] + "\n```(truncated)"
                try:
                    requests.post(webhook_url, json={"content": followup_content}, timeout=10)
                except requests.exceptions.RequestException as e:
                    log(f"[!] Discord follow-up IOC message failed for {alert.domain}: {e}")
    except requests.exceptions.Timeout:
        log(f"[!] Discord webhook timeout for {alert.domain}")
    except requests.exceptions.RequestException as e:
        log(f"[!] Discord webhook request failed for {alert.domain}: {e}")

    if extra_webhook_url:
        try:
            requests.post(extra_webhook_url, json=payload, timeout=10)
        except requests.exceptions.RequestException as e:
            log(f"[!] Watched-org Discord webhook failed for {alert.domain}: {e}")
