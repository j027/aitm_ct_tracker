import sys
import os
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.discord import build_embed, _build_minimal_embed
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


class TestDiscordEmbedTitleAndColor:
    """Tests for embed title and color."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_known_attacker_title_and_color(self):
        embed = build_embed(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com"],
                is_known_attacker=True,
            )
        )
        assert "Certificate Transparency Alert" in embed["title"]
        assert embed["color"] == 0xFF0000

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_pattern_match_title_and_color(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                is_known_attacker=False,
            )
        )
        assert "Potential Target Match" in embed["title"]
        assert embed["color"] == 0xFFA500


class TestDiscordTargetResolution:
    """Tests for target organization resolution scenarios."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_target_info_passed_directly(self):
        """Known attacker domain with no api-ID, target resolved from scanning all_domains."""
        embed = build_embed(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com", "api-529aed63.evil.com"],
                is_known_attacker=True,
                target_info=SAMPLE_TARGET,
            )
        )
        target_fields = [f for f in embed["fields"] if "Target Organization" in f["name"]]
        assert len(target_fields) == 1
        assert "Test University" in target_fields[0]["value"]
        assert "security@test.edu" in target_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_target_info_from_state_lookup(self):
        """api-ID in matched domain, target found in state.target_mapping."""
        from ct_watcher import state

        original = state.state.target_mapping.copy()
        try:
            state.state.target_mapping = SAMPLE_TARGET_MAPPING
            embed = build_embed(
                _make_alert(
                    domain="api-529aed63.evil.com",
                    all_domains=["api-529aed63.evil.com"],
                    api_ids=["529aed63"],
                )
            )
            target_fields = [f for f in embed["fields"] if "Target Organization" in f["name"]]
            assert len(target_fields) == 1
            assert "Test University" in target_fields[0]["value"]
        finally:
            state.state.target_mapping = original

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_unknown_target_hex_id(self):
        """api-ID in matched domain but not in target_mapping."""
        from ct_watcher import state

        original = state.state.target_mapping.copy()
        try:
            state.state.target_mapping = {}
            embed = build_embed(
                _make_alert(
                    domain="api-abcdef.evil.com",
                    all_domains=["api-abcdef.evil.com"],
                    is_known_attacker=False,
                    api_ids=["abcdef"],
                )
            )
            duo_fields = [f for f in embed["fields"] if f["name"] == "🔑 Duo ID"]
            assert len(duo_fields) == 1
            assert "abcdef" in duo_fields[0]["value"]
        finally:
            state.state.target_mapping = original

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_no_api_id_no_target(self):
        """Bare domain with no api-ID and no target_info passed."""
        embed = build_embed(
            _make_alert(
                domain="attacker.com",
                all_domains=["attacker.com"],
            )
        )
        target_fields = [f for f in embed["fields"] if "Target Organization" in f["name"]]
        hex_fields = [f for f in embed["fields"] if f["name"] == "Hex ID"]
        assert len(target_fields) == 0
        assert len(hex_fields) == 0

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_known_attacker_sets_red_color(self):
        """Known attacker with target info should have red color."""
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                is_known_attacker=True,
                target_info=SAMPLE_TARGET,
            )
        )
        assert embed["color"] == 0xFF0000


class TestDiscordFieldOrdering:
    """Tests for field ordering in the embed."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", True)
    def test_email_status_before_actions(self):
        """Email Status field must appear before Actions field."""
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                email_status_details="Email sent successfully",
                email_status_state="sent",
            )
        )
        field_names = [f["name"] for f in embed["fields"]]
        email_status_idx = field_names.index("Email Status")
        actions_idx = field_names.index("📣 Actions")
        assert email_status_idx < actions_idx

    @patch("ct_watcher.discord.EMAIL_ENABLED", True)
    def test_email_status_after_all_domains(self):
        """Email Status field must appear after All Domains in Certificate."""
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                email_status_details="Email sent successfully",
                email_status_state="sent",
            )
        )
        field_names = [f["name"] for f in embed["fields"]]
        all_domains_idx = field_names.index("All Domains in Certificate")
        email_status_idx = field_names.index("Email Status")
        assert email_status_idx > all_domains_idx


class TestDiscordDuoCheck:
    """Tests for the advisory Duo hostname status."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_invalid_duo_shows_status_and_details(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={
                    "abcde": DuoCheckResult("invalid", ["54.241.191.167"]),
                },
            )
        )

        duo_field = [f for f in embed["fields"] if f["name"] == "🔑 Duo ID"][0]
        assert "❌ invalid Duo" in duo_field["value"]

        check_field = [f for f in embed["fields"] if f["name"] == "🔎 Duo Hostname Check"][0]
        assert "api-abcde.duosecurity.com" in check_field["value"]
        assert "54.241.191.167" in check_field["value"]
        assert "known-invalid wildcard" in check_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_valid_duo_has_no_detail_field(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={
                    "abcde": DuoCheckResult("valid", ["3.145.240.61"]),
                },
            )
        )

        duo_field = [f for f in embed["fields"] if f["name"] == "🔑 Duo ID"][0]
        assert "✅ valid Duo" in duo_field["value"]
        assert not [f for f in embed["fields"] if f["name"] == "🔎 Duo Hostname Check"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_unknown_duo_shows_lookup_failure(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("unknown", [])},
            )
        )

        check_field = [f for f in embed["fields"] if f["name"] == "🔎 Duo Hostname Check"][0]
        assert "DNS lookup failed" in check_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_keyword_and_invalid_duo_render_together(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "examkeyword.evil.example.com"],
                keyword_matches=[_keyword_match()],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("invalid", ["54.241.191.167"])},
                target_info={"name": "Example University", "email": "security@example.edu"},
            )
        )

        field_names = [f["name"] for f in embed["fields"]]
        assert "📋 Matched keyword(s)" in field_names
        assert "🔑 Duo ID" in field_names
        assert "🔎 Duo Hostname Check" in field_names

        duo_field = [f for f in embed["fields"] if f["name"] == "🔑 Duo ID"][0]
        assert "❌ invalid Duo" in duo_field["value"]
        check_field = [f for f in embed["fields"] if f["name"] == "🔎 Duo Hostname Check"][0]
        assert "api-abcde.duosecurity.com" in check_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_valid_unknown_duo_shows_similarweb_lookup(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                unknown_duo_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
            )
        )

        lookup_field = [
            f for f in embed["fields"] if f["name"] == "🔎 Similarweb — Unknown Valid Duo"
        ][0]
        assert "`api-abcde.duosecurity.com`" in lookup_field["value"]
        assert (
            "https://www.similarweb.com/website/api-abcde.duosecurity.com/#traffic"
            in lookup_field["value"]
        )

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_valid_known_target_has_no_similarweb_lookup(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.com",
                all_domains=["api-abcde.evil.com"],
                api_ids=["abcde"],
                target_info={"name": "Example University", "email": "security@example.edu"},
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
            )
        )

        assert not [f for f in embed["fields"] if f["name"] == "🔎 Similarweb — Unknown Valid Duo"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_non_valid_unknown_duo_has_no_similarweb_lookup(self):
        for check in (
            DuoCheckResult("invalid", ["54.241.191.167"]),
            DuoCheckResult("unknown", []),
        ):
            embed = build_embed(
                _make_alert(
                    domain="api-abcde.evil.com",
                    all_domains=["api-abcde.evil.com"],
                    api_ids=["abcde"],
                    unknown_duo_ids=["abcde"],
                    duo_checks={"abcde": check},
                )
            )

            assert not [
                f for f in embed["fields"] if f["name"] == "🔎 Similarweb — Unknown Valid Duo"
            ]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_mixed_duo_ids_show_similarweb_only_for_valid_unknown(self):
        embed = build_embed(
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

        lookup_field = [
            f for f in embed["fields"] if f["name"] == "🔎 Similarweb — Unknown Valid Duo"
        ][0]
        assert "api-abcde.duosecurity.com" in lookup_field["value"]
        assert "api-fghij.duosecurity.com" not in lookup_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_keyword_and_valid_duo_render_together(self):
        embed = build_embed(
            _make_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "examkeyword.evil.example.com"],
                keyword_matches=[_keyword_match()],
                api_ids=["abcde"],
                duo_checks={"abcde": DuoCheckResult("valid", ["3.145.240.61"])},
                target_info={"name": "Example University", "email": "security@example.edu"},
            )
        )

        field_names = [f["name"] for f in embed["fields"]]
        assert "📋 Matched keyword(s)" in field_names
        assert "🔑 Duo ID" in field_names
        assert "🔎 Duo Hostname Check" not in field_names

        duo_field = [f for f in embed["fields"] if f["name"] == "🔑 Duo ID"][0]
        assert "✅ valid Duo" in duo_field["value"]


class TestDiscordEmbedFields:
    """Tests for individual field rendering."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_keyword_fields_show_actual_matches_without_target_key(self):
        embed = build_embed(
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
        field_names = [f["name"] for f in embed["fields"]]
        assert "🔑 Keyword" not in field_names

        matched_fields = [f for f in embed["fields"] if f["name"] == "📋 Matched keyword(s)"]
        assert len(matched_fields) == 1
        assert matched_fields[0]["value"] == "`samplekeyword`"
        assert "example" not in matched_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_multiple_keyword_targets_are_grouped(self):
        embed = build_embed(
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

        field = [f for f in embed["fields"] if f["name"] == "📋 Keyword Targets"][0]
        assert "Example University" in field["value"]
        assert "`alpha`" in field["value"]
        assert "alpha.evil.example.com" in field["value"]
        assert "Example College" in field["value"]
        assert "`beta`, `sample`" in field["value"]
        assert "beta.evil.example.com" in field["value"]
        assert not [f for f in embed["fields"] if f["name"] == "📋 Matched keyword(s)"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_matched_domain_defanged(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
            )
        )
        matched_field = [f for f in embed["fields"] if f["name"] == "Matched Domain"][0]
        assert "api-529aed63[.]evil[.]com" in matched_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_freshness_discord_timestamp(self):
        ts = 1700000000
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                not_before=ts,
            )
        )
        freshness_field = [f for f in embed["fields"] if f["name"] == "Certificate Freshness"][0]
        assert freshness_field["value"] == "<t:1700000000:R>"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_freshness_unknown(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                not_before=None,
            )
        )
        freshness_field = [f for f in embed["fields"] if f["name"] == "Certificate Freshness"][0]
        assert freshness_field["value"] == "Unknown"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_domain_count(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com", "evil.com", "www.evil.com"],
            )
        )
        count_field = [f for f in embed["fields"] if f["name"] == "Domain Count"][0]
        assert count_field["value"] == "3"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_registrar_shown(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar="Namecheap",
            )
        )
        reg_field = [f for f in embed["fields"] if f["name"] == "Registrar"][0]
        assert reg_field["value"] == "Namecheap"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_confirmed_attacker_ip_match_field(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                confirmed_attacker_ip_matches=["1.2.3.4", "5.6.7.8"],
            )
        )
        ip_match_fields = [f for f in embed["fields"] if "Confirmed Attacker IP Match" in f["name"]]
        assert len(ip_match_fields) == 1
        assert "1.2.3.4" in ip_match_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_ip_addresses_with_cdn_tags(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                all_ips=["1.2.3.4", "5.6.7.8"],
                non_cdn_ips=["1.2.3.4"],
            )
        )
        ip_fields = [f for f in embed["fields"] if "IP Addresses" in f["name"]]
        assert len(ip_fields) == 1
        assert "1.2.3.4 (non-cdn)" in ip_fields[0]["value"]
        assert "5.6.7.8 (cdn)" in ip_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_nameserver_info(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                nameservers_list=["ns1.cloudflare.com"],
                is_cloudflare=True,
            )
        )
        cf_field = [f for f in embed["fields"] if "Cloudflare Nameservers" in f["name"]][0]
        assert "Yes" in cf_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_domain_registered_discord_timestamp(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                reg_date="2024-01-15",
            )
        )
        reg_field = [f for f in embed["fields"] if "Domain Registered" in f["name"]][0]
        assert reg_field["value"] == "<t:1705276800:R>"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_domain_registered_invalid_date(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                reg_date="not-a-date",
            )
        )
        reg_field = [f for f in embed["fields"] if "Domain Registered" in f["name"]][0]
        assert reg_field["value"] == "not-a-date"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_domain_registered_unknown(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                reg_date=None,
            )
        )
        reg_field = [f for f in embed["fields"] if "Domain Registered" in f["name"]][0]
        assert reg_field["value"] == "Unknown (RDAP unavailable)"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_certkit_field_present(self):
        url = "https://www.certkit.io/tools/ct-logs/certificate?sha256=abcd1234"
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                certkit_url=url,
            )
        )
        certkit_fields = [f for f in embed["fields"] if f["name"] == "🔗 CertKit"]
        assert len(certkit_fields) == 1
        assert f"[View on CertKit]({url})" in certkit_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_certkit_field_absent_when_none(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                certkit_url=None,
            )
        )
        certkit_fields = [f for f in embed["fields"] if f["name"] == "🔗 CertKit"]
        assert len(certkit_fields) == 0


class TestDiscordAllDomainsBlock:
    """Tests for all domains rendering."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_all_domains_defanged(self):
        embed = build_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com", "evil.com"],
            )
        )
        domains_field = [f for f in embed["fields"] if "All Domains in Certificate" in f["name"]][0]
        assert "api-529aed63[.]evil[.]com" in domains_field["value"]
        assert "evil[.]com" in domains_field["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_domains_capped_at_50(self):
        domains = [f"api-529aed63.sub{i}.evil.com" for i in range(60)]
        embed = build_embed(
            _make_alert(
                domain=domains[0],
                all_domains=domains,
            )
        )
        domains_field = [f for f in embed["fields"] if "All Domains in Certificate" in f["name"]][0]
        assert "api-529aed63[.]sub0[.]evil[.]com" in domains_field["value"]
        assert "api-529aed63[.]sub59[.]evil[.]com" not in domains_field["value"]


class TestMinimalEmbed:
    """Tests for _build_minimal_embed fallback."""

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_minimal_embed_has_required_fields(self):
        embed = _build_minimal_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com", "evil.com"],
                registrar="Namecheap",
                not_before=1700000000,
                reg_date=None,
            )
        )
        field_names = [f["name"] for f in embed["fields"]]
        assert "Matched Domain" in field_names
        assert "Domain Count" in field_names
        assert "Registrar" in field_names
        assert "Certificate Freshness" in field_names

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_minimal_embed_freshness_discord_timestamp(self):
        ts = 1700000000
        embed = _build_minimal_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar="Namecheap",
                not_before=ts,
                reg_date=None,
            )
        )
        freshness_field = [f for f in embed["fields"] if f["name"] == "Certificate Freshness"][0]
        assert freshness_field["value"] == "<t:1700000000:R>"

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_minimal_embed_confirmed_ip_match(self):
        embed = _build_minimal_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar="Namecheap",
                not_before=None,
                confirmed_attacker_ip_matches=["1.2.3.4"],
                reg_date=None,
            )
        )
        ip_fields = [f for f in embed["fields"] if "Confirmed Attacker IP Match" in f["name"]]
        assert len(ip_fields) == 1
        assert "1.2.3.4" in ip_fields[0]["value"]

    @patch("ct_watcher.discord.EMAIL_ENABLED", False)
    def test_minimal_embed_domain_registered_timestamp(self):
        embed = _build_minimal_embed(
            _make_alert(
                domain="api-529aed63.evil.com",
                all_domains=["api-529aed63.evil.com"],
                registrar="Namecheap",
                not_before=None,
                reg_date="2024-01-15",
            )
        )
        reg_field = [f for f in embed["fields"] if "Domain Registered" in f["name"]][0]
        assert reg_field["value"] == "<t:1705276800:R>"
