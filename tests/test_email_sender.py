import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.email_sender import _build_email_body, send_automated_target_email
from ct_watcher.models import CAMPAIGN_SUBDOMAIN_METHOD, FuzzyAttribution
from ct_watcher.state import state

COASTAL = {
    "name": "Example Coastal University",
    "email": "security@coastal.example.test",
}


def _fuzzy_attribution():
    return FuzzyAttribution(
        target_info=COASTAL,
        confidence="high",
        method="fuzzy_duo_id",
        evidence=[
            "Observed Duo ID `aabb22` closely matches known Duo ID `aa11bb22` (edit distance 2)."
        ],
        watch_key="aa11bb22",
        observed_id="aabb22",
    )


class TestBuildEmailBody:
    def test_keyword_email_uses_only_matched_keywords(self):
        with patch.object(
            state,
            "email_template",
            "{IDENTIFIER}\n\nIOCs:\n{IOCS_LIST}",
        ):
            body = _build_email_body(
                all_domains=["samplekeyword.evil.example.com"],
                non_cdn_ips=None,
                api_ids=[],
                keyword_ids=["targetkey"],
                matched_keywords=["samplekeyword"],
            )

        assert "Matched keyword(s): samplekeyword" in body
        assert "targetkey" not in body
        assert "samplekeyword[.]evil[.]example[.]com" in body

    def test_duo_email_remains_unchanged(self):
        with patch.object(state, "email_template", "{IDENTIFIER}"):
            body = _build_email_body(
                all_domains=["api-deadbeef.evil.example.com"],
                non_cdn_ips=None,
                api_ids=["deadbeef"],
            )

        assert "Duo API hostname:" in body
        assert "https://api-deadbeef.duosecurity.com" in body

    def test_ignores_discord_mailto_template(self):
        with (
            patch.object(state, "email_template", "Standard body\n{IOCS_LIST}"),
            patch.object(state, "discord_email_template", "Discord-only body\n{IOCS_LIST}"),
        ):
            body = _build_email_body(
                all_domains=["evil.example.com"],
                non_cdn_ips=None,
                api_ids=[],
            )

        assert "Standard body" in body
        assert "Discord-only body" not in body


class TestCampaignSubdomainEmail:
    def test_campaign_subdomain_email_includes_plain_language_disclaimer(self):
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
        with patch.object(state, "email_template", "{IDENTIFIER}\n\nIOCs:\n{IOCS_LIST}"):
            body = _build_email_body(
                all_domains=["portal.campaign.example.test"],
                non_cdn_ips=None,
                api_ids=[],
                fuzzy_attribution=attribution,
            )

        assert "couldn't match this certificate directly" in body
        assert "shares a campaign subdomain" in body
        assert "`campaign.example.test`" in body
        assert "Please verify this attribution" in body

    def test_campaign_subdomain_email_requires_evidence(self):
        attribution = FuzzyAttribution(
            target_info=COASTAL,
            confidence="high",
            method=CAMPAIGN_SUBDOMAIN_METHOD,
        )
        with pytest.raises(ValueError, match="evidence is required"):
            _build_email_body(
                all_domains=["portal.campaign.example.test"],
                non_cdn_ips=None,
                api_ids=[],
                fuzzy_attribution=attribution,
            )


class TestFuzzyEmail:
    def test_fuzzy_email_includes_observed_id_evidence_and_warning(self):
        with patch.object(state, "email_template", "{IDENTIFIER}\n\nIOCs:\n{IOCS_LIST}"):
            body = _build_email_body(
                all_domains=["api-aabb22.phish.example.test"],
                non_cdn_ips=None,
                api_ids=["aabb22"],
                fuzzy_attribution=_fuzzy_attribution(),
            )

        assert "https://api-aabb22.duosecurity.com" in body
        assert "couldn't match this certificate directly" in body
        assert "close-match evidence" in body
        assert "target identifier" not in body
        assert "`aabb22`" in body
        assert "`aa11bb22`" in body
        assert "edit distance 2" in body

    def test_fuzzy_email_requires_evidence(self):
        fuzzy = FuzzyAttribution(
            target_info=COASTAL,
            confidence="high",
            method="fuzzy_duo_id",
        )
        with pytest.raises(ValueError, match="evidence is required"):
            _build_email_body(
                all_domains=["api-aabb22.phish.example.test"],
                non_cdn_ips=None,
                api_ids=["aabb22"],
                fuzzy_attribution=fuzzy,
            )

    def _send_with_watched_ids(self, watched_ids):
        with (
            patch.object(state, "email_template", "{IDENTIFIER}"),
            patch.object(state, "watched_org_ids", watched_ids),
            patch("ct_watcher.email_sender.EMAIL_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ONLY_WATCHED", True),
            patch("ct_watcher.email_sender.SMTP_USE_STARTTLS", False),
            patch("ct_watcher.email_sender.SMTP_USE_SSL", False),
            patch("ct_watcher.email_sender._smtp_ready", return_value=True),
            patch("ct_watcher.email_sender.smtplib.SMTP") as smtp_class,
        ):
            status = send_automated_target_email(
                target_info=COASTAL,
                domain="api-aabb22.phish.example.test",
                all_domains=["api-aabb22.phish.example.test"],
                non_cdn_ips=[],
                target_api_ids=["aabb22"],
                fuzzy_attribution=_fuzzy_attribution(),
            )
        return status, smtp_class

    def test_smtp_only_watched_accepts_canonical_fuzzy_key(self):
        status, smtp_class = self._send_with_watched_ids({"aa11bb22"})

        assert status.state == "sent"
        smtp_class.assert_called_once()

    def test_smtp_only_watched_rejects_unwatched_fuzzy_key(self):
        status, smtp_class = self._send_with_watched_ids(set())

        assert status.state == "skipped"
        assert "only emailing watched orgs" in status.details
        smtp_class.assert_not_called()

    def _send_keyword_with_watched_ids(self, watched_ids):
        with (
            patch.object(state, "email_template", "{IDENTIFIER}"),
            patch.object(state, "watched_org_ids", watched_ids),
            patch("ct_watcher.email_sender.EMAIL_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ONLY_WATCHED", True),
            patch("ct_watcher.email_sender.SMTP_USE_STARTTLS", False),
            patch("ct_watcher.email_sender.SMTP_USE_SSL", False),
            patch("ct_watcher.email_sender._smtp_ready", return_value=True),
            patch("ct_watcher.email_sender.smtplib.SMTP") as smtp_class,
        ):
            status = send_automated_target_email(
                target_info=COASTAL,
                domain="alpha.evil.example.test",
                all_domains=["alpha.evil.example.test"],
                non_cdn_ips=[],
                target_api_ids=[],
                keyword_target_ids=["alpha", "beta"],
                matched_keywords=["alpha"],
            )
        return status, smtp_class

    def test_smtp_only_watched_checks_all_keyword_target_ids(self):
        status, smtp_class = self._send_keyword_with_watched_ids({"beta"})

        assert status.state == "sent"
        smtp_class.assert_called_once()

    def test_smtp_only_watched_rejects_unwatched_keyword_target_ids(self):
        status, smtp_class = self._send_keyword_with_watched_ids({"gamma"})

        assert status.state == "skipped"
        smtp_class.assert_not_called()

    def _send_with_watched_alias(
        self,
        *,
        watched_ids,
        target_api_ids,
        keyword_target_ids,
        target_mapping,
        keyword_targets,
    ):
        with (
            patch.object(state, "email_template", "{IDENTIFIER}"),
            patch.object(state, "watched_org_ids", watched_ids),
            patch.object(state, "target_mapping", target_mapping),
            patch.object(state, "keyword_targets", keyword_targets),
            patch("ct_watcher.email_sender.EMAIL_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ENABLED", True),
            patch("ct_watcher.email_sender.SMTP_ONLY_WATCHED", True),
            patch("ct_watcher.email_sender.SMTP_USE_STARTTLS", False),
            patch("ct_watcher.email_sender.SMTP_USE_SSL", False),
            patch("ct_watcher.email_sender._smtp_ready", return_value=True),
            patch("ct_watcher.email_sender.smtplib.SMTP") as smtp_class,
        ):
            status = send_automated_target_email(
                target_info=COASTAL,
                domain="alpha.evil.example.test",
                all_domains=["alpha.evil.example.test"],
                non_cdn_ips=[],
                target_api_ids=target_api_ids,
                keyword_target_ids=keyword_target_ids,
                matched_keywords=["alpha"] if keyword_target_ids else None,
            )
        return status, smtp_class

    def test_smtp_only_watched_matches_keyword_id_for_duo_recipient(self):
        keyword_target = dict(COASTAL, type="keyword", keywords=["alpha"])
        status, smtp_class = self._send_with_watched_alias(
            watched_ids={"alpha"},
            target_api_ids=["abcde"],
            keyword_target_ids=[],
            target_mapping={"abcde": COASTAL},
            keyword_targets={"alpha": keyword_target},
        )

        assert status.state == "sent"
        smtp_class.assert_called_once()

    def test_smtp_only_watched_matches_duo_id_for_keyword_recipient(self):
        keyword_target = dict(COASTAL, type="keyword", keywords=["alpha"])
        status, smtp_class = self._send_with_watched_alias(
            watched_ids={"abcde"},
            target_api_ids=[],
            keyword_target_ids=["alpha"],
            target_mapping={"abcde": COASTAL},
            keyword_targets={"alpha": keyword_target},
        )

        assert status.state == "sent"
        smtp_class.assert_called_once()
