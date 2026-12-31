import sys
import os
import time
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.apprise import build_apprise_alert
from ct_watcher.models import AlertInfo, DuoCheckResult, KeywordTargetMatch


SAMPLE_TARGET = {"name": "Test University", "email": "security@test.edu"}
SAMPLE_TARGET_MAPPING = {"529aed63": SAMPLE_TARGET}


def _keyword_match(
    target_id="examkeyword",
    matched_keywords=None,
    match_domains=None,
    target=None,
):
    return KeywordTargetMatch(
        target_id=target_id,
        target_info=target or SAMPLE_TARGET,
        matched_keywords=matched_keywords or [target_id],
        match_domains=match_domains or [f"{target_id}.evil.example.com"],
    )


def _make_alert(**overrides):
    """Create an AlertInfo with sensible defaults for testing."""
    defaults = dict(
        domain="api-529aed63.evil.com",
        all_domains=["api-529aed63.evil.com"],
        not_before=None,
        is_known_attacker=False,
        registrar=None,
        is_cloudflare=False,
        nameservers_list=None,
        all_ips=None,
        non_cdn_ips=None,
        confirmed_attacker_ip_matches=None,
        reg_date=None,
        email_status_details="",
        email_status_state="pending",
        target_info=None,
        certkit_url=None,
        sha256=None,
        serial_number=None,
    )
    defaults.update(overrides)
    return AlertInfo(**defaults)


class TestAppriseAlertTitle:
    """Tests for alert title rendering."""

    def test_known_attacker_title(self):
        result = build_apprise_alert(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com"],
                is_known_attacker=True,
            )
        )
        assert "KNOWN ATTACKER DOMAIN DETECTED" in result

    def test_pattern_match_title(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                api_ids=["529aed63"],
            )
        )
        assert "Potential Target Match" in result


class TestAppriseTargetResolution:
    """Tests for target organization resolution scenarios."""

    def test_target_info_passed_directly(self):
        """Known attacker domain with no api-ID, target resolved from scanning all_domains."""
        result = build_apprise_alert(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com", "api-529aed63.evil.com"],
                is_known_attacker=True,
                target_info=SAMPLE_TARGET,
            )
        )
        assert "Test University" in result
        assert "security@test.edu" in result

    @patch("ct_watcher.apprise.state")
    def test_target_info_from_state_lookup(self, mock_state):
        """api-ID in matched domain, target found in state.target_mapping."""
        mock_state.target_mapping = SAMPLE_TARGET_MAPPING
        mock_state.email_template = ""
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                api_ids=["529aed63"],
            )
        )
        assert "Test University" in result
        assert "security@test.edu" in result

    @patch("ct_watcher.apprise.state")
    def test_unknown_target_hex_id(self, mock_state):
        """api-ID in matched domain but not in target_mapping."""
        mock_state.target_mapping = {}
        mock_state.email_template = ""
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcdef.evil.com",
                all_domains=["api-abcdef.evil.com"],
                api_ids=["abcdef"],
            )
        )
        assert "Duo ID:" in result
        assert "abcdef" in result

    def test_no_api_id_no_target(self):
        """Bare domain with no api-ID and no target_info passed."""
        result = build_apprise_alert(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com"],
            )
        )
        assert "Target Organization:" not in result
        assert "Hex ID:" not in result


class TestAppriseDuoCheck:
    """Tests for the advisory Duo hostname status."""

    def test_invalid_duo_shows_status_and_details(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={
                    "abcde": DuoCheckResult("invalid", ["54.241.191.167"]),
                },
            )
        )

        assert "`abcde` — ❌ invalid Duo" in result
        assert "**Duo Hostname Check:**" in result
        assert "api-abcde.duosecurity.com" in result
        assert "54.241.191.167" in result

    def test_valid_duo_has_status_but_no_details(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={
                    "abcde": DuoCheckResult("valid", ["3.145.240.61"]),
                },
            )
        )

        assert "`abcde` — ✅ valid Duo" in result
        assert "Duo Hostname Check:" not in result

    def test_unknown_duo_shows_lookup_failure(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("unknown", [])},
            )
        )

        assert "DNS lookup failed" in result

    def test_keyword_and_invalid_duo_render_together(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "examkeyword.evil.example.com"],
                keyword_matches=[_keyword_match()],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("invalid", ["54.241.191.167"])},
                target_info={"name": "Example University", "email": "security@example.edu"},
            )
        )

        assert "**Matched keyword(s):**" in result
        assert "**Duo ID:**" in result
        assert "**Duo Hostname Check:**" in result
        assert "api-abcde.duosecurity.com" in result
        assert "❌ invalid Duo" in result

    def test_valid_unknown_duo_shows_similarweb_lookup(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                unknown_duo_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
            )
        )

        assert "**Similarweb Lookup (valid Duo, unknown target):**" in result
        assert "`api-abcde.duosecurity.com`" in result
        assert "https://www.similarweb.com/website/api-abcde.duosecurity.com/#traffic" in result

    def test_valid_known_target_has_no_similarweb_lookup(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                target_info={"name": "Example University", "email": "security@example.edu"},
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
            )
        )

        assert "Similarweb Lookup" not in result

    def test_non_valid_unknown_duo_has_no_similarweb_lookup(self):
        invalid_result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                unknown_duo_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("invalid", ["54.241.191.167"])},
            )
        )
        unknown_result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                unknown_duo_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("unknown", [])},
            )
        )

        assert "Similarweb Lookup" not in invalid_result
        assert "Similarweb Lookup" not in unknown_result

    def test_mixed_duo_ids_show_similarweb_only_for_valid_unknown(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde", "fghij"],
                unknown_duo_ids=["abcde", "fghij"],
                duo_checks={
                    "abcde": DuoCheckResult("valid", ["3.145.240.61"]),
                    "fghij": DuoCheckResult("invalid", ["54.241.191.167"]),
                },
            )
        )

        assert "https://www.similarweb.com/website/api-abcde.duosecurity.com/#traffic" in result
        assert "https://www.similarweb.com/website/api-fghij.duosecurity.com/#traffic" not in result

    def test_keyword_and_valid_duo_render_together(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "examkeyword.evil.example.com"],
                keyword_matches=[_keyword_match()],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
                target_info={"name": "Example University", "email": "security@example.edu"},
            )
        )

        assert "**Matched keyword(s):**" in result
        assert "**Duo ID:**" in result
        assert "✅ valid Duo" in result
        assert "Duo Hostname Check:" not in result


class TestAppriseAlertFields:
    """Tests for individual field rendering."""

    def test_keyword_fields_show_actual_matches_without_target_key(self):
        result = build_apprise_alert(
            _make_alert(
                keyword_matches=[
                    _keyword_match(
                        target_id="example",
                        matched_keywords=["samplekeyword"],
                        match_domains=["samplekeyword.evil.example.com"],
                    )
                ],
            )
        )
        assert "**Keyword:**" not in result
        assert "**Matched keyword(s):** `samplekeyword`" in result
        assert "`example`" not in result

    def test_multiple_keyword_targets_are_grouped(self):
        result = build_apprise_alert(
            _make_alert(
                keyword_matches=[
                    _keyword_match(
                        target_id="alpha",
                        matched_keywords=["alpha"],
                        match_domains=["alpha.evil.example.com"],
                        target={"name": "Example University", "email": "security@example.edu"},
                    ),
                    _keyword_match(
                        target_id="beta",
                        matched_keywords=["beta", "sample"],
                        match_domains=["beta.evil.example.com"],
                        target={"name": "Example College", "email": "security@college.example"},
                    ),
                ]
            )
        )

        assert "**Keyword Targets:**" in result
        assert "**Example University** (security@example.edu)" in result
        assert "Matched keywords: `alpha`" in result
        assert "**Example College** (security@college.example)" in result
        assert "Matched keywords: `beta`, `sample`" in result
        assert "**Matched keyword(s):**" not in result

    def test_matched_domain_defanged(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
            )
        )
        assert "api-529aed63[.]evil[.]com" in result

    def test_email_status_included(self):
        with patch("ct_watcher.apprise.EMAIL_ENABLED", True):
            result = build_apprise_alert(
                _make_alert(
                    domain="api-529aed63.evil.com",
                    all_domains=["api-529aed63.evil.com"],
                    email_status_details="Email sent successfully",
                )
            )
        assert "Email Status:" in result
        assert "Email sent successfully" in result

    def test_email_status_omitted_when_disabled(self):
        with patch("ct_watcher.apprise.EMAIL_ENABLED", False):
            result = build_apprise_alert(
                _make_alert(
                    domain="api-529aed63.evil.com",
                    all_domains=["api-529aed63.evil.com"],
                    email_status_details="Email sent successfully",
                )
            )
        assert "Email Status:" not in result

    def test_registrar_shown(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar="Namecheap",
            )
        )
        assert "Namecheap" in result

    def test_registrar_unknown(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar=None,
            )
        )
        assert "Unknown" in result

    def test_confirmed_attacker_ip_match(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                all_ips=["1.2.3.4", "5.6.7.8"],
                confirmed_attacker_ip_matches=["1.2.3.4"],
            )
        )
        assert "Confirmed Attacker IP Match:" in result
        assert "1.2.3.4" in result

    def test_ip_addresses_with_cdn_tags(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                all_ips=["1.2.3.4", "5.6.7.8"],
                non_cdn_ips=["1.2.3.4"],
            )
        )
        assert "1.2.3.4 (non-cdn)" in result
        assert "5.6.7.8 (cdn)" in result

    def test_nameserver_info(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                nameservers_list=["ns1.cloudflare.com", "ns2.cloudflare.com"],
                is_cloudflare=True,
            )
        )
        assert "Cloudflare Nameservers:" in result
        assert "Yes" in result
        assert "ns1.cloudflare.com" in result

    def test_certkit_url_in_output(self):
        url = "https://www.certkit.io/tools/ct-logs/certificate?sha256=abcd1234"
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                certkit_url=url,
            )
        )
        assert "**CertKit:**" in result
        assert url in result

    def test_certkit_url_absent_when_none(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                certkit_url=None,
            )
        )
        assert "CertKit:" not in result


class TestAppriseAllDomainsBlock:
    """Tests for all domains rendering."""

    def test_all_domains_defanged(self):
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com", "evil.com"],
            )
        )
        assert "api-529aed63[.]evil[.]com" in result
        assert "evil[.]com" in result

    def test_domains_capped_at_50(self):
        domains = [f"api-529aed63.sub{i}.evil.com" for i in range(60)]
        result = build_apprise_alert(
            _make_alert(
                domain=domains[0],
                all_domains=domains,
            )
        )
        assert "... and 10 more" in result

    def test_freshness_in_output(self):
        ts = time.time() - 300
        result = build_apprise_alert(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                not_before=ts,
            )
        )
        assert "Certificate Freshness:" in result
        assert "5 minutes" in result
