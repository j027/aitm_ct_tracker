import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher import state
from ct_watcher.attribution import AttributionIndex
from ct_watcher.email_sender import EmailSendStatus
from ct_watcher.models import AlertInfo, FuzzyAttribution, NoiseDictionary
from ct_watcher.processor import _AlertMetadata, _dispatch_alert, _finalize_alert

COASTAL = {
    "name": "Example Coastal University",
    "email": "security@coastal.example.test",
}
EMPTY_NOISE = NoiseDictionary(frozenset(), ())
COASTAL_IDENTITY = "email:security@coastal.example.test"


def _mapping():
    return {
        "aa11bb22": COASTAL,
        "ee55ff66": {
            "name": "Example Northern University",
            "email": "security@northern.example.test",
        },
    }


def _run_finalize(api_ids, mapping, attribution_index=None):
    domain = f"api-{api_ids[0]}.phish.example.test"
    if attribution_index is None:
        attribution_index = AttributionIndex()
    with (
        patch.object(state.state, "target_mapping", mapping),
        patch.object(state.state, "keyword_targets", {}),
        patch.object(state.state, "noise_dictionary", EMPTY_NOISE),
        patch.object(state.state, "attribution_index", attribution_index),
        patch("ct_watcher.processor.send_automated_target_email") as send_email,
        patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
        patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
    ):
        send_email.return_value = EmailSendStatus("sent", "test")
        _finalize_alert(
            _AlertMetadata(
                domain=domain,
                all_domains=[domain, "coastalauth.phish.example.test"],
                not_before=None,
                is_known_attacker=True,
                registrar=None,
                is_cloudflare=True,
                nameservers_list=[],
                all_ips=[],
                non_cdn_ips=[],
                confirmed_attacker_ip_matches=[],
                reg_date=None,
                api_ids=api_ids,
                api_id=api_ids[0],
                certkit_url=None,
                sha256=None,
                serial_number=None,
                issuer=None,
            ),
            keyword_matches=None,
        )
    return send_email, dispatch_alert


class TestFuzzyFinalizeAlert:
    def test_high_confidence_fuzzy_match_sets_target_and_emails_observed_id(self):
        send_email, dispatch_alert = _run_finalize(["aabb22"], _mapping())

        assert send_email.call_count == 1
        call = send_email.call_args.kwargs
        assert call["target_info"] == COASTAL
        assert call["target_api_ids"] == ["aabb22"]
        fuzzy = call["fuzzy_attribution"]
        assert fuzzy.confidence == "high"
        assert fuzzy.method == "fuzzy_duo_id"
        assert fuzzy.watch_key == "aa11bb22"
        assert fuzzy.observed_id == "aabb22"

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == COASTAL
        assert alert.fuzzy_attribution is fuzzy

    def test_direct_target_does_not_run_fuzzy_matching(self):
        with patch("ct_watcher.processor.resolve_fuzzy_attribution") as resolver:
            send_email, dispatch_alert = _run_finalize(["aa11bb22"], _mapping())

        resolver.assert_not_called()
        assert send_email.call_args.kwargs["target_info"] == COASTAL
        assert send_email.call_args.kwargs.get("fuzzy_attribution") is None
        alert = dispatch_alert.call_args.args[0]
        assert alert.fuzzy_attribution is None

    def test_no_fuzzy_match_preserves_unknown_target_behavior(self):
        send_email, dispatch_alert = _run_finalize(["zz99yy"], _mapping())

        assert send_email.call_args.kwargs["target_info"] is None
        assert send_email.call_args.kwargs.get("fuzzy_attribution") is None
        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info is None
        assert alert.fuzzy_attribution is None

    def test_medium_alias_candidate_is_display_only_and_not_learned(self):
        mapping = {
            "abxypqrs": COASTAL,
            "ee55ff66": _mapping()["ee55ff66"],
        }
        index = AttributionIndex()
        index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)

        send_email, dispatch_alert = _run_finalize(["abpmzrs"], mapping, index)

        assert send_email.call_args.kwargs["target_info"] is None
        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info is None
        assert alert.fuzzy_attribution.confidence == "medium"
        assert alert.fuzzy_attribution.method == "fuzzy_alias"
        assert alert.fuzzy_attribution.target_info == COASTAL
        assert index.alias_identities("abpmzrs") == frozenset()

    def test_direct_and_high_fuzzy_alerts_update_alias_history(self):
        direct_index = AttributionIndex()
        _run_finalize(["aa11bb22"], _mapping(), direct_index)
        assert direct_index.alias_identities("aa11bb22") == frozenset({COASTAL_IDENTITY})

        fuzzy_index = AttributionIndex()
        _run_finalize(["aabb22"], _mapping(), fuzzy_index)
        assert fuzzy_index.alias_identities("aabb22") == frozenset({COASTAL_IDENTITY})

    def test_multi_target_direct_alert_records_each_target(self):
        index = AttributionIndex()

        _run_finalize(["aa11bb22", "ee55ff66"], _mapping(), index)

        assert index.alias_identities("aa11bb22") == frozenset({COASTAL_IDENTITY})
        assert index.alias_identities("ee55ff66") == frozenset(
            {"email:security@northern.example.test"}
        )


class TestFuzzyWatchedRouting:
    def _alert(self):
        fuzzy = FuzzyAttribution(
            target_info=COASTAL,
            confidence="high",
            method="fuzzy_duo_id",
            evidence=["Observed `aabb22` closely matches `aa11bb22`."],
            watch_key="aa11bb22",
            observed_id="aabb22",
        )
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
            target_info=COASTAL,
            api_ids=["aabb22"],
            fuzzy_attribution=fuzzy,
        )

    def test_watched_channel_uses_canonical_fuzzy_key(self):
        with (
            patch.object(state.state, "watched_org_ids", {"aa11bb22"}),
            patch("ct_watcher.processor.DISCORD_WEBHOOK", "primary"),
            patch("ct_watcher.processor.DISCORD_WEBHOOK_WATCHED", "watched"),
            patch("ct_watcher.processor.APPRISE_URLS", None),
            patch("ct_watcher.processor.APPRISE_URLS_WATCHED", None),
            patch("ct_watcher.processor.send_discord_alert") as send_discord,
            patch("ct_watcher.processor.log_alert_to_csv"),
        ):
            _dispatch_alert(self._alert())

        assert send_discord.call_args.kwargs["extra_webhook_url"] == "watched"

    def test_watched_keyword_alias_matches_canonical_fuzzy_target(self):
        keyword_target = dict(COASTAL, type="keyword", keywords=["samplealias"])
        with (
            patch.object(state.state, "watched_org_ids", {"samplealias"}),
            patch.object(state.state, "keyword_targets", {"samplealias": keyword_target}),
            patch("ct_watcher.processor.DISCORD_WEBHOOK", "primary"),
            patch("ct_watcher.processor.DISCORD_WEBHOOK_WATCHED", "watched"),
            patch("ct_watcher.processor.APPRISE_URLS", None),
            patch("ct_watcher.processor.APPRISE_URLS_WATCHED", None),
            patch("ct_watcher.processor.send_discord_alert") as send_discord,
            patch("ct_watcher.processor.log_alert_to_csv"),
        ):
            _dispatch_alert(self._alert())

        assert send_discord.call_args.kwargs["extra_webhook_url"] == "watched"

    def test_observed_mangled_id_is_not_used_for_watched_channel(self):
        with (
            patch.object(state.state, "watched_org_ids", {"aabb22"}),
            patch("ct_watcher.processor.DISCORD_WEBHOOK", "primary"),
            patch("ct_watcher.processor.DISCORD_WEBHOOK_WATCHED", "watched"),
            patch("ct_watcher.processor.APPRISE_URLS", None),
            patch("ct_watcher.processor.APPRISE_URLS_WATCHED", None),
            patch("ct_watcher.processor.send_discord_alert") as send_discord,
            patch("ct_watcher.processor.log_alert_to_csv"),
        ):
            _dispatch_alert(self._alert())

        assert send_discord.call_args.kwargs["extra_webhook_url"] is None
