import sys
import os
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.utils import (
    build_identifier_text,
    calculate_freshness,
    get_base_domain,
    is_base_domain_only_cert,
    is_watched_target,
)


class TestIsWatchedTarget:
    DUO = {"name": "Example University", "email": "security@example.edu"}
    KEYWORD = {
        "type": "keyword",
        "name": "Example University",
        "email": "security@example.edu",
        "keywords": ["samplekeyword"],
    }

    def _check(
        self,
        watched_ids,
        target_ids,
        target_infos,
        target_mapping=None,
        keyword_targets=None,
    ):
        return is_watched_target(
            watched_ids,
            target_ids,
            target_infos,
            target_mapping or {},
            keyword_targets or {},
        )

    def test_direct_duo_id_match(self):
        assert self._check({"abcde"}, ["abcde"], [])

    def test_direct_keyword_target_id_match(self):
        assert self._check({"samplekeyword"}, ["samplekeyword"], [])

    def test_watched_duo_id_matches_keyword_alert_for_same_target(self):
        assert self._check(
            {"abcde"},
            ["samplekeyword"],
            [self.KEYWORD],
            target_mapping={"abcde": self.DUO},
            keyword_targets={"samplekeyword": self.KEYWORD},
        )

    def test_watched_keyword_id_matches_duo_alert_for_same_target(self):
        assert self._check(
            {"samplekeyword"},
            ["abcde"],
            [self.DUO],
            target_mapping={"abcde": self.DUO},
            keyword_targets={"samplekeyword": self.KEYWORD},
        )

    def test_unrelated_watched_id_does_not_match(self):
        assert not self._check(
            {"otherorg"},
            ["abcde"],
            [self.DUO],
            target_mapping={"abcde": self.DUO},
            keyword_targets={"samplekeyword": self.KEYWORD},
        )

    def test_identity_falls_back_to_name_without_email(self):
        duo = {"name": "Example University"}
        keyword = {"type": "keyword", "name": "Example University"}
        assert self._check(
            {"abcde"},
            ["samplekeyword"],
            [keyword],
            target_mapping={"abcde": duo},
            keyword_targets={"samplekeyword": keyword},
        )

    def test_watched_ids_are_case_insensitive(self):
        assert self._check(
            {"ABCDE"},
            ["abcde"],
            [self.DUO],
            target_mapping={"abcde": self.DUO},
        )


class TestCalculateFreshness:
    """Tests for calculate_freshness function."""

    def test_freshness_none(self):
        assert calculate_freshness(None) == "Unknown"
        assert calculate_freshness(None, fmt="plain") == "Unknown"

    def test_freshness_discord_format(self):
        ts = 1700000000
        result = calculate_freshness(ts, fmt="discord")
        assert result == "<t:1700000000:R>"

    def test_freshness_discord_format_float(self):
        ts = 1700000000.75
        result = calculate_freshness(ts, fmt="discord")
        assert result == "<t:1700000000:R>"

    def test_freshness_plain_seconds(self):
        ts = time.time() - 42
        result = calculate_freshness(ts, fmt="plain")
        assert result == "42 seconds"

    def test_freshness_plain_minutes(self):
        ts = time.time() - 1800
        result = calculate_freshness(ts, fmt="plain")
        assert result == "30 minutes"

    def test_freshness_plain_hours(self):
        ts = time.time() - 10800
        result = calculate_freshness(ts, fmt="plain")
        assert result == "3 hours"

    def test_freshness_plain_future_timestamp(self):
        ts = time.time() + 100
        result = calculate_freshness(ts, fmt="plain")
        assert result == "0 seconds"

    def test_freshness_default_format_is_discord(self):
        ts = 1700000000
        result = calculate_freshness(ts)
        assert result == "<t:1700000000:R>"


class TestBaseDomain:
    def test_simple_tld(self):
        assert get_base_domain("api-abc.evil.com") == "evil.com"
        assert get_base_domain("evil.com") == "evil.com"

    def test_multi_part_tld(self):
        assert get_base_domain("phish.co.uk") == "phish.co.uk"
        assert get_base_domain("test.com.au") == "test.com.au"

    def test_shared_hosting_platform(self):
        assert get_base_domain("myapp.azurewebsites.net") == "azurewebsites.net"
        assert get_base_domain("www.myapp.azurewebsites.net") == "azurewebsites.net"


class TestIsBaseDomainOnlyCert:
    """Tests for the auto-generated base-domain certificate filter."""

    def test_single_apex(self):
        assert is_base_domain_only_cert(["example.com"])

    def test_wildcard_and_apex(self):
        assert is_base_domain_only_cert(["*.example.com", "example.com"])
        assert is_base_domain_only_cert(["example.es", "*.example.es"])

    def test_apex_and_www(self):
        assert is_base_domain_only_cert(["example.com", "www.example.com"])

    def test_www_only(self):
        assert is_base_domain_only_cert(["www.example.com"])

    def test_wildcard_only(self):
        assert is_base_domain_only_cert(["*.example.com"])

    def test_normalizes_case_and_whitespace(self):
        assert is_base_domain_only_cert(["  WWW.Example.COM  "])

    def test_multi_part_tld(self):
        assert is_base_domain_only_cert(["*.example.co.uk", "example.co.uk"])

    def test_bulk_parking_multiple_apexes(self):
        assert is_base_domain_only_cert(["example.com", "example.net", "example.org"])

    def test_api_subdomain_not_filtered(self):
        assert not is_base_domain_only_cert(["api-1234abcd.example.com", "auth.example.com"])

    def test_single_custom_subdomain_not_filtered(self):
        assert not is_base_domain_only_cert(["blog.example.com"])

    def test_mail_subdomain_not_filtered(self):
        assert not is_base_domain_only_cert(["www.example.com", "mail.example.com"])

    def test_m_prefix_not_filtered(self):
        assert not is_base_domain_only_cert(["m.example.com", "m.example.org"])

    def test_mixed_base_and_target_subdomain_not_filtered(self):
        assert not is_base_domain_only_cert(
            [
                "example.com",
                "*.example.com",
                "api-1234abcd.x.example.com",
            ]
        )

    def test_empty_list_not_filtered(self):
        assert not is_base_domain_only_cert([])


class TestBuildIdentifierText:
    def test_single_duo_id(self):
        result = build_identifier_text(api_ids=["deadbeef"])
        assert "https://api-deadbeef.duosecurity.com" in result
        assert "Duo API hostname:" in result
        assert result.count("https://api-") == 1

    def test_multiple_duo_ids(self):
        result = build_identifier_text(api_ids=["deadbeef", "cafebabe"])
        assert "https://api-deadbeef.duosecurity.com" in result
        assert "https://api-cafebabe.duosecurity.com" in result
        assert result.count("https://api-") == 2

    def test_keyword_match(self):
        result = build_identifier_text(
            keyword_ids=["targetkey"],
            matched_keywords=["samplekeyword"],
        )
        assert "Matched keyword(s): samplekeyword" in result
        assert "targetkey" not in result

    def test_duo_and_keyword_identifiers_are_combined(self):
        result = build_identifier_text(
            api_ids=["deadbeef"],
            keyword_ids=["example"],
            matched_keywords=["samplekeyword"],
        )
        assert "Matched keyword(s): samplekeyword" in result
        assert "https://api-deadbeef.duosecurity.com" in result

    def test_multiple_matched_keywords(self):
        result = build_identifier_text(
            keyword_ids=["morgan"],
            matched_keywords=["morgan", "mailladfmro"],
        )
        assert "Matched keyword(s): morgan, mailladfmro" in result

    def test_keyword_requires_matched_keywords(self):
        with pytest.raises(ValueError, match="matched_keywords is required"):
            build_identifier_text(keyword_ids=["legacy-key"])

    def test_keyword_attribution_note(self):
        result = build_identifier_text(
            keyword_ids=["targetkey"],
            matched_keywords=["samplekeyword"],
        )
        assert "keyword match" in result
        assert "more likely to result in false positives" in result

    def test_empty_returns_empty(self):
        result = build_identifier_text()
        assert result == ""

    def test_empty_api_ids_returns_empty(self):
        result = build_identifier_text(api_ids=[])
        assert result == ""
