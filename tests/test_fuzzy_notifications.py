import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.apprise import build_apprise_alert
from ct_watcher.discord import build_embed
from ct_watcher.models import CAMPAIGN_SUBDOMAIN_METHOD, AlertInfo, FuzzyAttribution

COASTAL = {
    "name": "Example Coastal University",
    "email": "security@coastal.example.test",
}


def _fuzzy(confidence):
    method = "fuzzy_duo_id" if confidence == "high" else "fuzzy_alias"
    return FuzzyAttribution(
        target_info=COASTAL,
        confidence=confidence,
        method=method,
        evidence=["Observed Duo ID `aabb22` closely matches `aa11bb22`."],
        watch_key="aa11bb22",
        observed_id="aabb22",
    )


def _alert(confidence):
    return AlertInfo(
        domain="api-aabb22.phish.example.test",
        all_domains=["api-aabb22.phish.example.test"],
        not_before=None,
        is_known_attacker=True,
        registrar=None,
        is_cloudflare=True,
        nameservers_list=[],
        all_ips=[],
        non_cdn_ips=[],
        confirmed_attacker_ip_matches=[],
        reg_date=None,
        email_status_details="",
        email_status_state="skipped",
        target_info=COASTAL if confidence == "high" else None,
        api_ids=["aabb22"],
        fuzzy_attribution=_fuzzy(confidence),
    )


def test_high_confidence_fuzzy_fields_include_method_and_evidence():
    embed = build_embed(_alert("high"))
    field = next(field for field in embed["fields"] if field["name"] == "🔎 Fuzzy Attribution")
    assert "High confidence" in field["value"]
    assert "fuzzy_duo_id" in field["value"]
    assert "`aabb22`" in field["value"]

    text = build_apprise_alert(_alert("high"))
    assert "**Fuzzy Attribution:**" in text
    assert "High confidence" in text
    assert "`aa11bb22`" in text


def test_campaign_subdomain_attribution_has_distinct_label_and_verification_warning():
    attribution = FuzzyAttribution(
        target_info=COASTAL,
        confidence="high",
        method=CAMPAIGN_SUBDOMAIN_METHOD,
        evidence=[
            "Campaign subdomain `campaign.example.test` has a single strong prior attribution"
            " to Example Coastal University."
        ],
        watch_key="aa11bb22",
    )
    alert = _alert("high")
    alert.fuzzy_attribution = attribution

    embed = build_embed(alert)
    field = next(
        field for field in embed["fields"] if field["name"] == "🧭 Campaign Subdomain Attribution"
    )
    assert "campaign_subdomain_inferred" in field["value"]
    assert "`campaign.example.test`" in field["value"]
    assert "Please verify this attribution" in field["value"]

    text = build_apprise_alert(alert)
    assert "**Campaign Subdomain Attribution:**" in text
    assert "`campaign.example.test`" in text
    assert "Please verify this attribution" in text


def test_medium_possible_target_mentions_no_email_only_when_smtp_is_configured():
    with patch("ct_watcher.utils.automated_email_configured", return_value=True):
        embed = build_embed(_alert("medium"))
        field = next(
            field
            for field in embed["fields"]
            if field["name"] == "Possible Target (unconfirmed — no email sent)"
        )
        assert COASTAL["name"] in field["value"]
        assert COASTAL["email"] in field["value"]
        assert "`aabb22`" in field["value"]

        text = build_apprise_alert(_alert("medium"))
        assert "Possible Target (unconfirmed — no email sent)" in text
        assert COASTAL["email"] in text


def test_medium_possible_target_omits_email_claim_when_smtp_is_not_configured():
    with patch("ct_watcher.utils.automated_email_configured", return_value=False):
        embed = build_embed(_alert("medium"))
        field = next(
            field for field in embed["fields"] if field["name"] == "Possible Target (unconfirmed)"
        )
        assert "no email sent" not in field["name"]
        assert COASTAL["name"] in field["value"]

        text = build_apprise_alert(_alert("medium"))
        assert "Possible Target (unconfirmed)" in text
        assert "no email sent" not in text
