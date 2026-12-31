import json
import os
import sys
import threading
import time
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher import state
from ct_watcher.config import MAX_CERT_AGE_SECONDS
from ct_watcher.email_sender import EmailSendStatus
from ct_watcher.models import DuoCheckResult, KeywordTargetMatch
from ct_watcher.processor import (
    _build_certkit_url,
    _certificate_id,
    _claim_certificate,
    _finalize_alert,
    _handle_known_attacker,
    _handle_pattern_match,
    process_message,
)

_EMPTY_SHA256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
_SERIAL = "0526D195A45A0C210D819B7E85435FF35CC6"
_VALID_SHA256 = "A6D87DF509F3A01C1329873093ACAD5F4930BCB582B0CCD70790A1195E284BCA"
_COLON_SEP = ":"  # for constructing colon-separated hex strings in tests


def _keyword_match(
    target_id="examkeyword",
    target=None,
    matched_keywords=None,
    match_domains=None,
):
    return KeywordTargetMatch(
        target_id=target_id,
        target_info=target or {"name": "Example University", "email": "keyword@example.edu"},
        matched_keywords=matched_keywords or [target_id],
        match_domains=match_domains or [f"{target_id}.evil.example.com"],
    )


class TestBuildCertkitUrl:
    def test_normal_sha_with_colons(self):
        colon_sha = _COLON_SEP.join(_VALID_SHA256[i : i + 2] for i in range(0, 64, 2))
        url = _build_certkit_url(colon_sha, _SERIAL)
        expected = f"https://www.certkit.io/tools/ct-logs/certificate?sha256={_VALID_SHA256}"
        assert url == expected

    def test_normal_sha_without_colons(self):
        url = _build_certkit_url(_VALID_SHA256, _SERIAL)
        assert url == (f"https://www.certkit.io/tools/ct-logs/certificate?sha256={_VALID_SHA256}")

    def test_bogus_sha_falls_back_to_serial(self):
        url = _build_certkit_url(
            ":" + _EMPTY_SHA256[:2] + ":".join(_EMPTY_SHA256[i : i + 2] for i in range(2, 64, 2)),
            _SERIAL,
        )
        assert url == (f"https://www.certkit.io/tools/ct-logs/certificate?serial={_SERIAL}")

    def test_bogus_sha_without_serial_returns_none(self):
        url = _build_certkit_url(_EMPTY_SHA256, None)
        assert url is None

    def test_bogus_sha_case_insensitive(self):
        lower = _EMPTY_SHA256.lower()
        url = _build_certkit_url(
            ":".join(lower[i : i + 2] for i in range(0, 64, 2)),
            _SERIAL,
        )
        assert url == (f"https://www.certkit.io/tools/ct-logs/certificate?serial={_SERIAL}")

    def test_no_sha_uses_serial(self):
        url = _build_certkit_url(None, _SERIAL)
        assert url == (f"https://www.certkit.io/tools/ct-logs/certificate?serial={_SERIAL}")

    def test_no_sha_no_serial_returns_none(self):
        url = _build_certkit_url(None, None)
        assert url is None

    def test_empty_string_sha_uses_serial(self):
        url = _build_certkit_url("", _SERIAL)
        assert url == (f"https://www.certkit.io/tools/ct-logs/certificate?serial={_SERIAL}")

    def test_sha256_preferred_over_serial(self):
        url = _build_certkit_url(_VALID_SHA256, _SERIAL)
        assert url is not None
        assert "sha256=" in url
        assert "serial=" not in url


class TestFinalizeAlert:
    def test_keyword_matches_reach_email_and_alert(self):
        original_targets = state.state.keyword_targets
        state.state.keyword_targets = {
            "example": {
                "type": "keyword",
                "name": "Example University",
                "email": "security@example.edu",
                "keywords": ["samplekeyword", "notmatched"],
            }
        }
        try:
            with patch("ct_watcher.processor.send_automated_target_email") as send_email:
                with patch("ct_watcher.processor._dispatch_alert") as dispatch_alert:
                    send_email.return_value = EmailSendStatus("skipped", "test")
                    _finalize_alert(
                        domain="samplekeyword.evil.example.com",
                        all_domains=["samplekeyword.evil.example.com"],
                        not_before=None,
                        is_known_attacker=False,
                        registrar=None,
                        is_cloudflare=False,
                        nameservers_list=None,
                        all_ips=[],
                        non_cdn_ips=[],
                        confirmed_attacker_ip_matches=[],
                        reg_date=None,
                        api_ids=[],
                        api_id=None,
                        certkit_url=None,
                        sha256=None,
                        serial_number=None,
                        keyword_matches=[
                            KeywordTargetMatch(
                                target_id="example",
                                target_info=state.state.keyword_targets["example"],
                                matched_keywords=["samplekeyword"],
                                match_domains=["samplekeyword.evil.example.com"],
                            )
                        ],
                    )

            assert send_email.call_args.kwargs["keyword_target_ids"] == ["example"]
            assert send_email.call_args.kwargs["matched_keywords"] == ["samplekeyword"]
            alert = dispatch_alert.call_args.args[0]
            assert alert.keyword_matches[0].matched_keywords == ["samplekeyword"]
            assert alert.keyword_matches[0].target_id == "example"
        finally:
            state.state.keyword_targets = original_targets


class TestFinalizeAlertMultiKeyword:
    ALPHA = {
        "type": "keyword",
        "name": "Example University",
        "email": "security@example.edu",
        "keywords": ["alpha"],
    }
    BETA = {
        "type": "keyword",
        "name": "Example College",
        "email": "security@college.example",
        "keywords": ["beta", "sample"],
    }

    def setup_method(self):
        self.original_duo = state.state.target_mapping
        self.original_keyword = state.state.keyword_targets
        state.state.target_mapping = {}
        state.state.keyword_targets = {"alpha": self.ALPHA, "beta": self.BETA}

    def teardown_method(self):
        state.state.target_mapping = self.original_duo
        state.state.keyword_targets = self.original_keyword

    def _run(self, keyword_matches, api_ids=None, api_id=None):
        with (
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            _finalize_alert(
                domain="alpha.evil.example.com",
                all_domains=["alpha.evil.example.com", "beta.evil.example.com"],
                not_before=None,
                is_known_attacker=False,
                registrar=None,
                is_cloudflare=False,
                nameservers_list=None,
                all_ips=[],
                non_cdn_ips=[],
                confirmed_attacker_ip_matches=[],
                reg_date=None,
                api_ids=api_ids or [],
                api_id=api_id,
                certkit_url=None,
                sha256=None,
                serial_number=None,
                keyword_matches=keyword_matches,
            )
        return send_email, dispatch_alert

    def test_different_keyword_targets_receive_scoped_emails(self):
        matches = [
            _keyword_match(
                target_id="alpha",
                target=self.ALPHA,
                matched_keywords=["alpha"],
                match_domains=["alpha.evil.example.com"],
            ),
            _keyword_match(
                target_id="beta",
                target=self.BETA,
                matched_keywords=["beta", "sample"],
                match_domains=["beta.evil.example.com"],
            ),
        ]

        send_email, dispatch_alert = self._run(matches)

        assert send_email.call_count == 2
        alpha_call, beta_call = send_email.call_args_list
        assert alpha_call.kwargs["target_info"] == self.ALPHA
        assert alpha_call.kwargs["keyword_target_ids"] == ["alpha"]
        assert alpha_call.kwargs["matched_keywords"] == ["alpha"]
        assert beta_call.kwargs["target_info"] == self.BETA
        assert beta_call.kwargs["keyword_target_ids"] == ["beta"]
        assert beta_call.kwargs["matched_keywords"] == ["beta", "sample"]

        alert = dispatch_alert.call_args.args[0]
        assert [m.target_id for m in alert.keyword_matches] == ["alpha", "beta"]
        assert alert.target_info == self.ALPHA

    def test_keyword_targets_sharing_email_receive_one_combined_email(self):
        beta_same_email = dict(self.BETA, email=self.ALPHA["email"])
        matches = [
            _keyword_match(
                target_id="alpha",
                target=self.ALPHA,
                matched_keywords=["alpha"],
                match_domains=["alpha.evil.example.com"],
            ),
            _keyword_match(
                target_id="beta",
                target=beta_same_email,
                matched_keywords=["beta", "sample"],
                match_domains=["beta.evil.example.com"],
            ),
        ]

        send_email, _ = self._run(matches)

        assert send_email.call_count == 1
        call = send_email.call_args
        assert call.kwargs["target_info"]["email"] == "security@example.edu"
        assert call.kwargs["keyword_target_ids"] == ["alpha", "beta"]
        assert call.kwargs["matched_keywords"] == ["alpha", "beta", "sample"]

    def test_duo_and_keyword_target_sharing_email_are_combined(self):
        duo_target = {"name": "Example University", "email": "security@example.edu"}
        alpha_same_email = dict(self.ALPHA, email=duo_target["email"])
        state.state.target_mapping = {"abcde": duo_target}
        matches = [
            _keyword_match(
                target_id="alpha",
                target=alpha_same_email,
                matched_keywords=["alpha"],
                match_domains=["alpha.evil.example.com"],
            ),
            _keyword_match(
                target_id="beta",
                target=self.BETA,
                matched_keywords=["beta"],
                match_domains=["beta.evil.example.com"],
            ),
        ]

        send_email, _ = self._run(matches, api_ids=["abcde"], api_id="abcde")

        assert send_email.call_count == 2
        combined_call, beta_call = send_email.call_args_list
        assert combined_call.kwargs["target_api_ids"] == ["abcde"]
        assert combined_call.kwargs["keyword_target_ids"] == ["alpha"]
        assert combined_call.kwargs["matched_keywords"] == ["alpha"]
        assert beta_call.kwargs["target_api_ids"] == []
        assert beta_call.kwargs["keyword_target_ids"] == ["beta"]

    def test_all_keyword_targets_are_recorded_in_attribution_index(self):
        matches = [
            _keyword_match(target_id="alpha", target=self.ALPHA),
            _keyword_match(target_id="beta", target=self.BETA),
        ]
        with (
            patch.object(
                state.state.attribution_index, "record_attributed_alert"
            ) as record_attributed,
            patch.object(
                state.state.attribution_index, "record_snapshot_attribution"
            ) as record_snapshot,
        ):
            send_email, _ = self._run(matches)

        assert send_email.call_count == 2
        recorded = [call.kwargs["target_info"]["name"] for call in record_attributed.call_args_list]
        assert recorded == ["Example University", "Example College"]
        assert record_snapshot.call_count == 1

    def _dispatch_watched(self, keyword_matches, api_ids, watched_ids):
        original_watched = state.state.watched_org_ids
        state.state.watched_org_ids = watched_ids
        try:
            with (
                patch("ct_watcher.processor.send_automated_target_email") as send_email,
                patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
                patch("ct_watcher.processor.log_alert_to_csv"),
                patch("ct_watcher.processor.send_discord_alert") as send_discord,
                patch("ct_watcher.processor.DISCORD_WEBHOOK", "primary"),
                patch("ct_watcher.processor.DISCORD_WEBHOOK_WATCHED", "watched"),
                patch("ct_watcher.processor.APPRISE_URLS", None),
                patch("ct_watcher.processor.APPRISE_URLS_WATCHED", None),
            ):
                send_email.return_value = EmailSendStatus("sent", "test")
                _finalize_alert(
                    domain="alpha.evil.example.com",
                    all_domains=["alpha.evil.example.com", "beta.evil.example.com"],
                    not_before=None,
                    is_known_attacker=False,
                    registrar=None,
                    is_cloudflare=False,
                    nameservers_list=None,
                    all_ips=[],
                    non_cdn_ips=[],
                    confirmed_attacker_ip_matches=[],
                    reg_date=None,
                    api_ids=api_ids,
                    api_id=api_ids[0] if api_ids else None,
                    certkit_url=None,
                    sha256=None,
                    serial_number=None,
                    keyword_matches=keyword_matches,
                )
        finally:
            state.state.watched_org_ids = original_watched
        return send_discord

    def test_watched_duo_id_matches_keyword_only_alert_for_same_target(self):
        state.state.target_mapping = {"abcde": self.ALPHA}

        send_discord = self._dispatch_watched(
            [_keyword_match(target_id="alpha", target=self.ALPHA)],
            api_ids=[],
            watched_ids={"abcde"},
        )

        assert send_discord.call_args.kwargs["extra_webhook_url"] == "watched"

    def test_watched_keyword_id_matches_duo_only_alert_for_same_target(self):
        state.state.target_mapping = {"abcde": self.ALPHA}

        send_discord = self._dispatch_watched(
            [],
            api_ids=["abcde"],
            watched_ids={"alpha"},
        )

        assert send_discord.call_args.kwargs["extra_webhook_url"] == "watched"

    def test_watched_routing_checks_every_keyword_target(self):
        original_watched = state.state.watched_org_ids
        state.state.watched_org_ids = {"beta"}
        matches = [
            _keyword_match(target_id="alpha", target=self.ALPHA),
            _keyword_match(target_id="beta", target=self.BETA),
        ]
        try:
            with (
                patch("ct_watcher.processor.send_automated_target_email") as send_email,
                patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
                patch("ct_watcher.processor.log_alert_to_csv"),
                patch("ct_watcher.processor.send_discord_alert") as send_discord,
                patch("ct_watcher.processor.DISCORD_WEBHOOK", "primary"),
                patch("ct_watcher.processor.DISCORD_WEBHOOK_WATCHED", "watched"),
                patch("ct_watcher.processor.APPRISE_URLS", None),
                patch("ct_watcher.processor.APPRISE_URLS_WATCHED", None),
            ):
                send_email.return_value = EmailSendStatus("sent", "test")
                _finalize_alert(
                    domain="alpha.evil.example.com",
                    all_domains=["alpha.evil.example.com", "beta.evil.example.com"],
                    not_before=None,
                    is_known_attacker=False,
                    registrar=None,
                    is_cloudflare=False,
                    nameservers_list=None,
                    all_ips=[],
                    non_cdn_ips=[],
                    confirmed_attacker_ip_matches=[],
                    reg_date=None,
                    api_ids=[],
                    api_id=None,
                    certkit_url=None,
                    sha256=None,
                    serial_number=None,
                    keyword_matches=matches,
                )
        finally:
            state.state.watched_org_ids = original_watched

        assert send_discord.call_args.kwargs["extra_webhook_url"] == "watched"


class TestFinalizeAlertTargetPrecedence:
    DUO_A = {"name": "Duo University", "email": "duo@example.edu"}
    DUO_B = {"name": "Second Duo University", "email": "second@example.edu"}
    KEYWORD_A = {
        "type": "keyword",
        "name": "Keyword University",
        "email": "keyword@example.edu",
        "keywords": ["examkeyword"],
    }

    def setup_method(self):
        self.original_duo = state.state.target_mapping
        self.original_keyword = state.state.keyword_targets

    def teardown_method(self):
        state.state.target_mapping = self.original_duo
        state.state.keyword_targets = self.original_keyword

    def _run(self, *, api_ids, api_id, keyword_matches=None):
        with (
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            _finalize_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "examkeyword.evil.example.com"],
                not_before=None,
                is_known_attacker=False,
                registrar=None,
                is_cloudflare=False,
                nameservers_list=None,
                all_ips=[],
                non_cdn_ips=[],
                confirmed_attacker_ip_matches=[],
                reg_date=None,
                api_ids=api_ids,
                api_id=api_id,
                certkit_url=None,
                sha256=None,
                serial_number=None,
                keyword_matches=keyword_matches,
            )
        return send_email, dispatch_alert

    def test_same_org_sends_one_duo_email(self):
        state.state.target_mapping = {
            "abcde": {"name": "Example University", "email": "security@example.edu"}
        }
        state.state.keyword_targets = {
            "examkeyword": {
                "type": "keyword",
                "name": "Example University",
                "email": "security@example.edu",
                "keywords": ["examkeyword"],
            }
        }

        send_email, dispatch_alert = self._run(
            api_ids=["abcde"],
            api_id="abcde",
            keyword_matches=[_keyword_match(target=state.state.keyword_targets["examkeyword"])],
        )

        assert send_email.call_count == 1
        call = send_email.call_args
        assert call.kwargs["target_info"]["email"] == "security@example.edu"
        assert call.kwargs["target_api_ids"] == ["abcde"]
        assert call.kwargs["keyword_target_ids"] == ["examkeyword"]
        assert call.kwargs["matched_keywords"] == ["examkeyword"]

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == {
            "name": "Example University",
            "email": "security@example.edu",
        }
        assert alert.keyword_matches[0].target_id == "examkeyword"
        assert alert.keyword_matches[0].matched_keywords == ["examkeyword"]

    def test_different_orgs_send_one_email_each(self):
        state.state.target_mapping = {"abcde": self.DUO_A}
        state.state.keyword_targets = {"examkeyword": self.KEYWORD_A}

        send_email, dispatch_alert = self._run(
            api_ids=["abcde"],
            api_id="abcde",
            keyword_matches=[_keyword_match(target=self.KEYWORD_A)],
        )

        assert send_email.call_count == 2
        duo_call, keyword_call = send_email.call_args_list
        assert duo_call.kwargs["target_info"] == self.DUO_A
        assert duo_call.kwargs["target_api_ids"] == ["abcde"]
        assert duo_call.kwargs["keyword_target_ids"] == []

        assert keyword_call.kwargs["target_info"] == self.KEYWORD_A
        assert keyword_call.kwargs["target_api_ids"] == []
        assert keyword_call.kwargs["keyword_target_ids"] == ["examkeyword"]
        assert keyword_call.kwargs["matched_keywords"] == ["examkeyword"]

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == self.DUO_A

    def test_unknown_duo_falls_back_to_keyword(self):
        state.state.target_mapping = {}
        state.state.keyword_targets = {"examkeyword": self.KEYWORD_A}

        send_email, dispatch_alert = self._run(
            api_ids=["abcde"],
            api_id="abcde",
            keyword_matches=[_keyword_match(target=self.KEYWORD_A)],
        )

        assert send_email.call_count == 1
        call = send_email.call_args
        assert call.kwargs["target_info"] == self.KEYWORD_A
        assert call.kwargs["target_api_ids"] == []
        assert call.kwargs["keyword_target_ids"] == ["examkeyword"]

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == self.KEYWORD_A

    def test_multiple_duo_targets_and_keyword_send_one_per_email(self):
        state.state.target_mapping = {
            "abcde": self.DUO_A,
            "fghij": self.DUO_B,
        }
        state.state.keyword_targets = {"examkeyword": self.KEYWORD_A}

        send_email, dispatch_alert = self._run(
            api_ids=["abcde", "fghij"],
            api_id="abcde",
            keyword_matches=[_keyword_match(target=self.KEYWORD_A)],
        )

        assert send_email.call_count == 3
        calls = send_email.call_args_list
        assert [c.kwargs["target_info"]["email"] for c in calls] == [
            "duo@example.edu",
            "second@example.edu",
            "keyword@example.edu",
        ]
        assert [c.kwargs["target_api_ids"] for c in calls] == [
            ["abcde"],
            ["fghij"],
            [],
        ]

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == self.DUO_A

    def test_duplicate_duo_email_is_combined_into_one_email(self):
        state.state.target_mapping = {
            "abcde": self.DUO_A,
            "fghij": {
                "name": "Duplicate Duo University",
                "email": "duo@example.edu",
            },
        }

        send_email, _ = self._run(api_ids=["abcde", "fghij"], api_id="abcde")

        assert send_email.call_count == 1
        call = send_email.call_args
        assert call.kwargs["target_info"]["email"] == "duo@example.edu"
        assert call.kwargs["target_api_ids"] == ["abcde", "fghij"]


class TestFinalizeAlertDuoCheck:
    def test_duo_checks_are_populated_on_alert(self):
        with (
            patch(
                "ct_watcher.processor.send_automated_target_email",
                return_value=EmailSendStatus("skipped", "test"),
            ),
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
            patch(
                "ct_watcher.processor.check_duo_hostnames",
                return_value={
                    "abcde": DuoCheckResult("invalid", ["54.241.191.167"]),
                },
            ) as check_duo,
        ):
            _finalize_alert(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com"],
                not_before=None,
                is_known_attacker=False,
                registrar=None,
                is_cloudflare=False,
                nameservers_list=None,
                all_ips=[],
                non_cdn_ips=[],
                confirmed_attacker_ip_matches=[],
                reg_date=None,
                api_ids=["abcde"],
                api_id="abcde",
                certkit_url=None,
                sha256=None,
                serial_number=None,
                keyword_matches=None,
            )

        check_duo.assert_called_once_with(["abcde"])
        alert = dispatch_alert.call_args.args[0]
        assert alert.duo_checks["abcde"].status == "invalid"
        assert alert.duo_checks["abcde"].a_records == ["54.241.191.167"]

    def test_unknown_duo_ids_include_only_ids_not_in_target_mapping(self):
        original_mapping = state.state.target_mapping
        state.state.target_mapping = {
            "known1": {"name": "Known University", "email": "security@known.edu"},
        }
        try:
            with (
                patch(
                    "ct_watcher.processor.send_automated_target_email",
                    return_value=EmailSendStatus("skipped", "test"),
                ),
                patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
                patch(
                    "ct_watcher.processor.check_duo_hostnames",
                    return_value={
                        "known1": DuoCheckResult("valid", ["1.2.3.4"]),
                        "newid1": DuoCheckResult("valid", ["5.6.7.8"]),
                        "newid2": DuoCheckResult("invalid", ["54.241.191.167"]),
                    },
                ),
            ):
                _finalize_alert(
                    domain="api-known1.evil.example.com",
                    all_domains=["api-known1.evil.example.com"],
                    not_before=None,
                    is_known_attacker=False,
                    registrar=None,
                    is_cloudflare=False,
                    nameservers_list=None,
                    all_ips=[],
                    non_cdn_ips=[],
                    confirmed_attacker_ip_matches=[],
                    reg_date=None,
                    api_ids=["known1", "newid1", "newid2"],
                    api_id="known1",
                    certkit_url=None,
                    sha256=None,
                    serial_number=None,
                    keyword_matches=None,
                )

            alert = dispatch_alert.call_args.args[0]
            assert alert.unknown_duo_ids == ["newid1", "newid2"]
        finally:
            state.state.target_mapping = original_mapping


class TestCertificateId:
    def test_normalizes_serial_and_includes_issuer(self):
        leaf_cert = {
            "issuer": {"aggregated": "/C=US/O=Let's Encrypt/CN=YR1"},
            "serial_number": "05:ca:92:62:0f:1a:f0:3f:10:de:b7:32:87:15:6d:78:a6:0c",
        }
        assert _certificate_id(leaf_cert) == (
            "/C=US/O=Let's Encrypt/CN=YR1|05CA92620F1AF03F10DEB73287156D78A60C"
        )

    def test_precert_and_final_share_identity(self):
        issuer = {"aggregated": "/C=US/O=Let's Encrypt/CN=YR1"}
        serial = "0683C1427540AE396C468108F2285219DF6F"
        precert = {
            "issuer": issuer,
            "serial_number": serial,
            "sha256": (
                "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:"
                "E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
            ),
        }
        final = {
            "issuer": issuer,
            "serial_number": serial,
            "sha256": (
                "3E:89:F3:5B:F6:92:24:3E:79:F1:79:C6:12:D9:1E:C1:69:DD:13:40:"
                "C6:05:4A:6F:7B:2D:A3:E8:75:39:C1:75"
            ),
        }
        assert _certificate_id(precert) == _certificate_id(final)

    def test_missing_serial_returns_none(self):
        assert _certificate_id({"issuer": {"aggregated": "/C=US/O=Test"}}) is None

    def test_empty_serial_returns_none(self):
        assert _certificate_id({"serial_number": "  ", "issuer": {"aggregated": "x"}}) is None


class TestClaimCertificate:
    def test_first_claim_wins(self):
        state.state.clear_alerted_certificates()
        assert _claim_certificate("issuer|AAAA") is True
        assert _claim_certificate("issuer|AAAA") is False
        assert "AAAA" in state.state.alerted_serials

    def test_seeded_serial_blocks_claim(self):
        state.state.clear_alerted_certificates()
        state.state.alerted_serials.add("AAAA")
        assert _claim_certificate("issuer|AAAA") is False

    def test_invalid_certificate_id_without_separator_is_rejected(self):
        state.state.clear_alerted_certificates()
        with pytest.raises(ValueError, match="Invalid certificate ID"):
            _claim_certificate("AAAA")

    def test_concurrent_claims_only_one_wins(self):
        state.state.clear_alerted_certificates()
        results = []
        results_lock = threading.Lock()

        def worker():
            claimed = _claim_certificate("issuer|CONCURRENT")
            with results_lock:
                results.append(claimed)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert sum(results) == 1


class TestHandlerCertificateDedup:
    domain = "host1.example-university.test"
    all_domains = [
        "host1.example-university.test",
        "api-1234abcd.example-university.test",
        "auth.example-university.test",
        "assets.example-university.test",
    ]

    def _run_known_attacker(self, cert_id):
        with (
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.get_attacker_ips_for_domain", return_value=([], [])),
            patch("ct_watcher.processor._finalize_alert") as finalize,
        ):
            result = _handle_known_attacker(
                domain=self.domain,
                all_domains=self.all_domains,
                cert_id=cert_id,
                not_before=None,
            )
        return result, finalize

    def test_same_certificate_alerts_once(self):
        state.state.clear_alerted_certificates()
        first, first_finalize = self._run_known_attacker("issuer|AAAA")
        second, second_finalize = self._run_known_attacker("issuer|AAAA")

        assert first is True
        assert first_finalize.call_count == 1
        assert second is False
        assert second_finalize.call_count == 0

    def test_different_certificates_with_shared_san_both_alert(self):
        state.state.clear_alerted_certificates()
        first, first_finalize = self._run_known_attacker("issuer|AAAA")
        second, second_finalize = self._run_known_attacker("issuer|BBBB")

        assert first is True
        assert second is True
        assert first_finalize.call_count == 1
        assert second_finalize.call_count == 1

    def test_low_confidence_pattern_does_not_claim_certificate(self):
        state.state.clear_alerted_certificates()
        with (
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.resolve_and_classify", return_value=([], [])),
            patch("ct_watcher.processor._finalize_alert") as finalize,
        ):
            result = _handle_pattern_match(
                domain="api-abcde.evil.example.com",
                all_domains=["api-abcde.evil.example.com", "other.evil.example.com"],
                cert_id="issuer|CCCC",
                not_before=None,
            )

        assert result is False
        assert finalize.call_count == 0
        assert "issuer|CCCC" not in state.state.alerted_certificates

    def test_high_confidence_pattern_claims_certificate(self):
        state.state.clear_alerted_certificates()
        with (
            patch(
                "ct_watcher.processor.get_nameservers",
                return_value=(True, ["ns.cloudflare.com"]),
            ),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.resolve_and_classify", return_value=([], [])),
            patch("ct_watcher.processor.track_resolved_ips"),
            patch("ct_watcher.processor._finalize_alert") as finalize,
        ):
            first = _handle_pattern_match(
                domain="api-1234abcd.evil.example.com",
                all_domains=["api-1234abcd.evil.example.com", "other.evil.example.com"],
                cert_id="issuer|DDDD",
                not_before=None,
            )
            second = _handle_pattern_match(
                domain="api-1234abcd.evil.example.com",
                all_domains=["api-1234abcd.evil.example.com", "other.evil.example.com"],
                cert_id="issuer|DDDD",
                not_before=None,
            )

        assert first is True
        assert second is False
        assert finalize.call_count == 1


class TestPatternKeywordEnrichment:
    DUO_TARGET = {"name": "Duo University", "email": "duo@example.edu"}
    KEYWORD_TARGET = {
        "type": "keyword",
        "name": "Keyword University",
        "email": "keyword@example.edu",
        "keywords": ["examkeyword"],
    }

    def setup_method(self):
        self.original_duo = state.state.target_mapping
        self.original_keyword = state.state.keyword_targets
        self.original_known_attacker_domains = state.state.known_attacker_domains
        state.state.clear_alerted_certificates()
        state.state.known_attacker_domains = set()
        state.state.target_mapping = {"abcde": self.DUO_TARGET}
        state.state.keyword_targets = {"examkeyword": self.KEYWORD_TARGET}

    def teardown_method(self):
        state.state.target_mapping = self.original_duo
        state.state.keyword_targets = self.original_keyword
        state.state.known_attacker_domains = self.original_known_attacker_domains
        state.state.clear_alerted_certificates()

    def _message(self):
        leaf_cert = {
            "all_domains": [
                "api-abcde.evil.example.com",
                "examkeyword.evil.example.com",
            ],
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": "ABC123",
            "not_before": time.time(),
        }
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def test_pattern_match_forwards_keyword(self):
        with patch("ct_watcher.processor._handle_pattern_match") as handler:
            process_message(self._message())

        handler.assert_called_once()
        kwargs = handler.call_args.kwargs
        assert kwargs["api_ids"] == ["abcde"]
        matches = kwargs["keyword_matches"]
        assert len(matches) == 1
        assert matches[0].target_id == "examkeyword"
        assert matches[0].match_domains == ["examkeyword.evil.example.com"]
        assert matches[0].matched_keywords == ["examkeyword"]

    def test_pattern_match_emails_duo_and_keyword_orgs(self):
        with (
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.resolve_and_classify", return_value=([], [])),
            patch("ct_watcher.processor.track_resolved_ips"),
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            process_message(self._message())

        assert send_email.call_count == 2
        assert [c.kwargs["target_info"]["email"] for c in send_email.call_args_list] == [
            "duo@example.edu",
            "keyword@example.edu",
        ]
        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info["email"] == "duo@example.edu"
        assert alert.keyword_matches[0].target_id == "examkeyword"
        assert alert.keyword_matches[0].matched_keywords == ["examkeyword"]
        assert alert.issuer == "/C=US/O=Test/CN=Test"


class TestMultipleKeywordTargetsEndToEnd:
    DUO = {"name": "Example University", "email": "duo@example.edu"}
    ALPHA = {
        "type": "keyword",
        "name": "Example University",
        "email": "security@example.edu",
        "keywords": ["alpha"],
    }
    BETA = {
        "type": "keyword",
        "name": "Example College",
        "email": "security@college.example",
        "keywords": ["beta", "sample"],
    }

    def setup_method(self):
        self.original_duo = state.state.target_mapping
        self.original_keyword = state.state.keyword_targets
        self.original_known_domains = state.state.known_attacker_domains
        self.original_known_ips = state.state.known_attacker_ips
        state.state.target_mapping = {}
        state.state.keyword_targets = {"alpha": self.ALPHA, "beta": self.BETA}
        state.state.known_attacker_domains = set()
        state.state.known_attacker_ips = set()
        state.state.clear_alerted_certificates()
        state.state.total_alerts_count = 0

    def teardown_method(self):
        state.state.target_mapping = self.original_duo
        state.state.keyword_targets = self.original_keyword
        state.state.known_attacker_domains = self.original_known_domains
        state.state.known_attacker_ips = self.original_known_ips
        state.state.clear_alerted_certificates()

    @staticmethod
    def _message(all_domains, serial):
        leaf_cert = {
            "all_domains": all_domains,
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": serial,
            "not_before": time.time(),
        }
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def test_duo_pattern_alert_includes_every_matching_keyword_target(self):
        state.state.target_mapping = {"abcde": self.DUO}

        with (
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.resolve_and_classify", return_value=([], [])),
            patch("ct_watcher.processor.track_resolved_ips"),
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            process_message(
                self._message(
                    [
                        "api-abcde.evil.example.com",
                        "alpha.evil.example.com",
                        "beta.evil.example.com",
                    ],
                    "PATTERN_MULTI",
                )
            )

        assert send_email.call_count == 3
        assert [call.kwargs["target_info"]["email"] for call in send_email.call_args_list] == [
            "duo@example.edu",
            "security@example.edu",
            "security@college.example",
        ]
        assert dispatch_alert.call_count == 1
        alert = dispatch_alert.call_args.args[0]
        assert alert.api_ids == ["abcde"]
        assert [match.target_id for match in alert.keyword_matches] == ["alpha", "beta"]

    def test_known_attacker_alert_includes_every_matching_keyword_target(self):
        state.state.known_attacker_domains = {"evil-known.test"}

        with (
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch(
                "ct_watcher.processor.get_attacker_ips_for_domain",
                return_value=([], []),
            ),
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            process_message(
                self._message(
                    [
                        "host.evil-known.test",
                        "alpha.evil.example.com",
                        "beta.evil.example.com",
                    ],
                    "KNOWN_MULTI",
                )
            )

        assert send_email.call_count == 2
        assert dispatch_alert.call_count == 1
        alert = dispatch_alert.call_args.args[0]
        assert alert.is_known_attacker is True
        assert [match.target_id for match in alert.keyword_matches] == ["alpha", "beta"]

    def test_keyword_only_alert_resolves_once_claims_once_and_sends_all_targets(self):
        state.state.known_attacker_ips = {"1.2.3.4"}

        def resolve(domain):
            if domain.startswith("beta."):
                return ["1.2.3.4"], ["1.2.3.4"]
            return [], []

        message = self._message(
            ["alpha.evil.example.com", "beta.evil.example.com"],
            "KEYWORD_ONLY_MULTI",
        )
        with (
            patch("ct_watcher.processor.resolve_and_classify", side_effect=resolve) as resolve_ip,
            patch("ct_watcher.processor.get_nameservers", return_value=(False, [])),
            patch("ct_watcher.processor.get_domain_info", return_value=(None, None)),
            patch("ct_watcher.processor.track_resolved_ips") as track_ip,
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            process_message(message)
            process_message(message)

        assert [call.args[0] for call in resolve_ip.call_args_list] == [
            "alpha.evil.example.com",
            "beta.evil.example.com",
        ]
        track_ip.assert_called_once_with(["1.2.3.4"], ["1.2.3.4"], "beta.evil.example.com")
        assert send_email.call_count == 2
        assert [call.kwargs["keyword_target_ids"] for call in send_email.call_args_list] == [
            ["alpha"],
            ["beta"],
        ]
        assert dispatch_alert.call_count == 1
        alert = dispatch_alert.call_args.args[0]
        assert alert.domain == "beta.evil.example.com"
        assert [match.target_id for match in alert.keyword_matches] == ["alpha", "beta"]
        assert state.state.total_alerts_count == 1


class TestCertificateAgeGuard:
    NOW = 1_700_000_000.0

    def _message(self, not_before, serial="ABCDEF"):
        leaf_cert = {
            "all_domains": ["api-1234abcd.evil-known.test"],
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": serial,
        }
        if not_before is not None:
            leaf_cert["not_before"] = not_before
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def _run(self, message):
        state.state.clear_alerted_certificates()
        state.state.cert_count = 0
        with (
            patch("ct_watcher.processor.time.time", return_value=self.NOW),
            patch("ct_watcher.processor.is_known_attacker_domain", return_value=True),
            patch("ct_watcher.processor._handle_known_attacker") as handler,
            patch("ct_watcher.processor.log") as log,
        ):
            process_message(message)
        return handler, log

    def test_fresh_certificate_alerts_and_counts(self):
        handler, _ = self._run(self._message(self.NOW - 300, serial="FRESH"))
        assert handler.call_count == 1
        assert state.state.cert_count == 1

    def test_stale_certificate_skipped_without_counting(self):
        handler, _ = self._run(self._message(self.NOW - MAX_CERT_AGE_SECONDS - 1, serial="STALE"))
        assert handler.call_count == 0
        assert state.state.cert_count == 0

    def test_boundary_certificate_alerts(self):
        handler, _ = self._run(self._message(self.NOW - MAX_CERT_AGE_SECONDS, serial="BOUNDARY"))
        assert handler.call_count == 1
        assert state.state.cert_count == 1

    def test_missing_not_before_skipped_with_log(self):
        handler, log = self._run(self._message(None, serial="MISSING"))
        assert handler.call_count == 0
        assert state.state.cert_count == 0
        assert any("invalid not_before" in str(call.args[0]) for call in log.call_args_list)

    def test_malformed_not_before_skipped_with_log(self):
        handler, log = self._run(self._message("not-a-timestamp", serial="MALFORMED"))
        assert handler.call_count == 0
        assert state.state.cert_count == 0
        assert any("invalid not_before" in str(call.args[0]) for call in log.call_args_list)


class TestRestartDedupSeed:
    NOW = 1_700_000_000.0

    def test_seeded_serial_skips_message_before_handler(self):
        state.state.clear_alerted_certificates()
        state.state.alerted_serials.add("SEEDED")
        leaf_cert = {
            "all_domains": ["api-1234abcd.evil-known.test"],
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": "SEEDED",
            "not_before": self.NOW - 300,
        }
        message = json.dumps(
            {"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}}
        )
        try:
            with (
                patch("ct_watcher.processor.time.time", return_value=self.NOW),
                patch("ct_watcher.processor.is_known_attacker_domain", return_value=True),
                patch("ct_watcher.processor._handle_known_attacker") as handler,
            ):
                process_message(message)
            handler.assert_not_called()
        finally:
            state.state.clear_alerted_certificates()


class TestAutoGeneratedBaseCertSkip:
    NOW = 1_700_000_000.0

    def setup_method(self):
        state.state.clear_alerted_certificates()
        state.state.cert_count = 0

    def _message(self, all_domains, serial="ABCDEF", not_before=None):
        leaf_cert = {
            "all_domains": all_domains,
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": serial,
            "not_before": self.NOW - 300 if not_before is None else not_before,
        }
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def _run(self, message, is_known_attacker=True):
        with (
            patch("ct_watcher.processor.time.time", return_value=self.NOW),
            patch(
                "ct_watcher.processor.is_known_attacker_domain",
                return_value=is_known_attacker,
            ),
            patch("ct_watcher.processor._handle_known_attacker") as known_attacker,
            patch("ct_watcher.processor._handle_pattern_match") as pattern_match,
            patch("ct_watcher.processor._handle_keyword_match") as keyword_match,
            patch("ct_watcher.processor.log") as log,
        ):
            process_message(message)
        return known_attacker, pattern_match, keyword_match, log

    @staticmethod
    def _skip_log_lines(log):
        return [
            str(call.args[0])
            for call in log.call_args_list
            if "base-domain certificate" in str(call.args[0])
        ]

    def test_known_attacker_base_cert_skipped_with_log(self):
        known_attacker, pattern_match, keyword_match, log = self._run(
            self._message(["*.example.com", "example.com"], serial="SKIP_KNOWN")
        )
        assert known_attacker.call_count == 0
        assert pattern_match.call_count == 0
        assert keyword_match.call_count == 0
        assert state.state.cert_count == 1
        assert len(self._skip_log_lines(log)) == 1

    def test_retransmission_is_silent(self):
        message = self._message(["*.example.com", "example.com"], serial="SKIP_RETRANSMIT")
        with (
            patch("ct_watcher.processor.time.time", return_value=self.NOW),
            patch("ct_watcher.processor.is_known_attacker_domain", return_value=True),
            patch("ct_watcher.processor._handle_known_attacker"),
            patch("ct_watcher.processor._handle_pattern_match"),
            patch("ct_watcher.processor._handle_keyword_match"),
            patch("ct_watcher.processor.log") as log,
        ):
            process_message(message)
            process_message(message)
        assert state.state.cert_count == 1
        assert len(self._skip_log_lines(log)) == 1

    def test_unknown_base_cert_flows_silently(self):
        known_attacker, pattern_match, keyword_match, log = self._run(
            self._message(["example.com"], serial="FLOW_UNKNOWN"),
            is_known_attacker=False,
        )
        assert known_attacker.call_count == 0
        assert pattern_match.call_count == 0
        assert keyword_match.call_count == 0
        assert state.state.cert_count == 1
        assert self._skip_log_lines(log) == []

    def test_cert_with_target_subdomain_still_handled(self):
        known_attacker, _, _, log = self._run(
            self._message(
                [
                    "example.com",
                    "*.example.com",
                    "api-1234abcd.x.example.com",
                ],
                serial="KEEP_SUBDOMAIN",
            )
        )
        assert known_attacker.call_count == 1
        assert state.state.cert_count == 1
        assert self._skip_log_lines(log) == []

    def test_stale_base_cert_not_counted_or_logged(self):
        known_attacker, _, _, log = self._run(
            self._message(
                ["*.example.com", "example.com"],
                serial="STALE_KNOWN",
                not_before=self.NOW - MAX_CERT_AGE_SECONDS - 1,
            )
        )
        assert known_attacker.call_count == 0
        assert state.state.cert_count == 0
        assert self._skip_log_lines(log) == []


class TestDateLikeDuoIdFilter:
    NOW = 1_700_000_000.0

    def setup_method(self):
        self.original_target_mapping = state.state.target_mapping
        self.original_keyword_targets = state.state.keyword_targets
        state.state.target_mapping = {}
        state.state.keyword_targets = {}
        state.state.clear_alerted_certificates()
        state.state.cert_count = 0

    def teardown_method(self):
        state.state.target_mapping = self.original_target_mapping
        state.state.keyword_targets = self.original_keyword_targets
        state.state.clear_alerted_certificates()
        state.state.cert_count = 0

    def _message(self, all_domains, serial):
        leaf_cert = {
            "all_domains": all_domains,
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": serial,
            "not_before": self.NOW - 300,
        }
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def _run(self, all_domains, serial):
        with (
            patch("ct_watcher.processor.time.time", return_value=self.NOW),
            patch("ct_watcher.processor.is_known_attacker_domain", return_value=False),
            patch("ct_watcher.processor._handle_pattern_match") as pattern_match,
            patch("ct_watcher.processor._handle_keyword_match") as keyword_match,
            patch("ct_watcher.processor.log"),
        ):
            process_message(self._message(all_domains, serial))
        return pattern_match, keyword_match

    def test_date_like_ids_do_not_trigger_pattern_handler(self):
        pattern_match, keyword_match = self._run(
            [
                "api-20261209.phish.example.com",
                "api-20261220.phish.example.com",
                "www.phish.example.com",
            ],
            "DATE_FILTERED",
        )
        pattern_match.assert_not_called()
        keyword_match.assert_not_called()

    def test_date_like_known_target_still_alerts(self):
        state.state.target_mapping = {
            "20261218": {"name": "Target University", "email": "security@example.edu"}
        }

        pattern_match, _ = self._run(
            ["api-20261218.phish.example.com", "www.phish.example.com"],
            "DATE_TARGET",
        )

        pattern_match.assert_called_once()
        assert pattern_match.call_args.kwargs["api_ids"] == ["20261218"]

    def test_mixed_cert_only_passes_real_duo_id(self):
        pattern_match, _ = self._run(
            ["api-20261209.phish.example.com", "api-529aed63.phish.example.com"],
            "DATE_MIXED",
        )

        pattern_match.assert_called_once()
        assert pattern_match.call_args.kwargs["api_ids"] == ["529aed63"]


class TestKeywordExclusionsInProcessing:
    NOW = 1_700_000_000.0

    @staticmethod
    def _message(all_domains, serial):
        leaf_cert = {
            "all_domains": all_domains,
            "issuer": {"aggregated": "/C=US/O=Test/CN=Test"},
            "serial_number": serial,
            "not_before": TestKeywordExclusionsInProcessing.NOW - 300,
        }
        return json.dumps({"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert}})

    def _run(self, all_domains, serial, is_known_attacker=False):
        original_targets = state.state.keyword_targets
        state.state.keyword_targets = {
            "example": {
                "type": "keyword",
                "name": "Example Org",
                "email": "test@example.edu",
                "keywords": ["acme", "sample"],
                "exclude_domains": ["example.edu"],
            }
        }
        state.state.clear_alerted_certificates()
        state.state.cert_count = 0
        try:
            with (
                patch("ct_watcher.processor.time.time", return_value=self.NOW),
                patch(
                    "ct_watcher.processor.is_known_attacker_domain",
                    return_value=is_known_attacker,
                ),
                patch("ct_watcher.processor._handle_known_attacker") as known_attacker,
                patch("ct_watcher.processor._handle_pattern_match") as pattern_match,
                patch("ct_watcher.processor._handle_keyword_match") as keyword_match,
            ):
                process_message(self._message(all_domains, serial))
        finally:
            state.state.keyword_targets = original_targets
        return known_attacker, pattern_match, keyword_match

    def test_excluded_keyword_domain_does_not_trigger_keyword_handler(self):
        _, pattern_match, keyword_match = self._run(
            ["acme.example.edu"],
            serial="EXCLUDED_ONLY",
        )
        assert pattern_match.call_count == 0
        assert keyword_match.call_count == 0

    def test_mixed_certificate_passes_only_non_excluded_domains(self):
        _, _, keyword_match = self._run(
            ["acme.example.edu", "acme.evil.com"],
            serial="MIXED_KEYWORD",
        )
        assert keyword_match.call_count == 1
        assert keyword_match.call_args.args[3][0].match_domains == ["acme.evil.com"]

    def test_exclusion_does_not_block_duo_pattern_detection(self):
        _, pattern_match, keyword_match = self._run(
            ["api-1234abcd.evil.com", "acme.example.edu"],
            serial="DUO_WITH_EXCLUDED_KEYWORD",
        )
        assert pattern_match.call_count == 1
        assert keyword_match.call_count == 0

    def test_exclusion_does_not_block_known_attacker_detection(self):
        known_attacker, _, keyword_match = self._run(
            ["acme.example.edu"],
            serial="KNOWN_WITH_EXCLUDED_KEYWORD",
            is_known_attacker=True,
        )
        assert known_attacker.call_count == 1
        assert keyword_match.call_count == 0
