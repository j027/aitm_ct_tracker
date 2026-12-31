import csv
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher import state
from ct_watcher.attribution import (
    AttributionIndex,
    build_attribution_index,
    extract_campaign_subdomain,
    resolve_fuzzy_attribution,
)
from ct_watcher.email_sender import EmailSendStatus
from ct_watcher.models import CAMPAIGN_SUBDOMAIN_METHOD, NoiseDictionary
from ct_watcher.processor import _AlertMetadata, _finalize_alert

EMPTY_NOISE = NoiseDictionary(frozenset(), ())
SYNTHETIC = {
    "name": "Example Synthetic University",
    "email": "security@synthetic.example.test",
}
SYNTHETIC_COLLEGE = {
    "name": "Example Synthetic College",
    "email": "security@synthetic-college.example.test",
}
SYNTHETIC_IDENTITY = "email:security@synthetic.example.test"


def _mapping():
    return {
        "ab12cd34": SYNTHETIC,
        "ee55ff66": SYNTHETIC_COLLEGE,
    }


class TestExtractCampaignSubdomain:
    def test_returns_immediate_parent_subdomain(self):
        assert extract_campaign_subdomain("app.campaign.example.com") == "campaign.example.com"

    def test_strips_wildcard_prefix(self):
        assert extract_campaign_subdomain("*.app.campaign.example.com") == "campaign.example.com"

    def test_rejects_campaign_apex(self):
        assert extract_campaign_subdomain("campaign.example.com") is None

    def test_rejects_host_directly_under_registrable_domain(self):
        assert extract_campaign_subdomain("host.example.com") is None

    def test_rejects_registrable_domain(self):
        assert extract_campaign_subdomain("example.com") is None

    def test_uses_public_suffix_list_for_multi_part_suffix(self):
        assert extract_campaign_subdomain("app.campaign.example.co.uk") == "campaign.example.co.uk"


class TestCampaignSubdomainIndex:
    def _index_with_anchor(self, mapping=None):
        mapping = mapping or _mapping()
        index = AttributionIndex()
        index.record_snapshot_attribution(
            api_ids=["ab12cd34"],
            all_domains=["api-ab12cd34.campaign.example.com"],
            target_mapping=mapping,
            keyword_targets={},
            noise_dictionary=EMPTY_NOISE,
        )
        return index

    def test_snapshot_derives_anchor_without_stored_target_fields(self, tmp_path):
        mapping = {"ab12cd34": SYNTHETIC}
        path = tmp_path / "alerts.csv"
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=["alert_timestamp", "domain", "all_domains", "api_id", "api_ids"],
            )
            writer.writeheader()
            writer.writerow(
                {
                    "alert_timestamp": "2026-01-01T00:00:00+00:00",
                    "domain": "api-ax2c34.campaign.example.com",
                    "all_domains": "api-ax2c34.campaign.example.com",
                    "api_id": "ax2c34",
                    "api_ids": "ax2c34",
                }
            )

        index = build_attribution_index(mapping, {}, EMPTY_NOISE, path)

        match = index.eligible_campaign_subdomain_target("campaign.example.com")
        assert match is not None
        assert match[0] == SYNTHETIC
        assert match[1] == SYNTHETIC_IDENTITY

    def test_unique_strong_target_resolves_unknown_host_on_campaign_subdomain(self):
        index = self._index_with_anchor()

        result = resolve_fuzzy_attribution(
            [],
            ["portal.campaign.example.com"],
            _mapping(),
            EMPTY_NOISE,
            index,
        )

        assert result is not None
        assert result.confidence == "high"
        assert result.method == CAMPAIGN_SUBDOMAIN_METHOD
        assert result.target_info == SYNTHETIC
        assert result.watch_key == "ab12cd34"
        assert result.observed_id is None
        assert "`campaign.example.com`" in result.evidence[0]

    def test_conflicting_keyword_target_blocks_inference(self):
        index = AttributionIndex()
        keyword_targets = {
            "sharedportal": {
                "type": "keyword",
                "name": SYNTHETIC_COLLEGE["name"],
                "email": SYNTHETIC_COLLEGE["email"],
                "keywords": ["sharedportal"],
                "exclude_domains": [],
            }
        }
        index.record_snapshot_attribution(
            api_ids=["ab12cd34"],
            all_domains=[
                "api-ab12cd34.campaign.example.com",
                "sharedportal.campaign.example.com",
            ],
            target_mapping=_mapping(),
            keyword_targets=keyword_targets,
            noise_dictionary=EMPTY_NOISE,
        )

        assert index.eligible_campaign_subdomain_target("campaign.example.com") is None
        assert (
            resolve_fuzzy_attribution(
                [],
                ["portal.campaign.example.com"],
                _mapping(),
                EMPTY_NOISE,
                index,
            )
            is None
        )

    def test_keyword_only_snapshot_does_not_create_strong_anchor(self):
        index = AttributionIndex()
        keyword_targets = {
            "sharedportal": {
                "type": "keyword",
                "name": SYNTHETIC_COLLEGE["name"],
                "email": SYNTHETIC_COLLEGE["email"],
                "keywords": ["sharedportal"],
                "exclude_domains": [],
            }
        }
        index.record_snapshot_attribution(
            api_ids=[],
            all_domains=["sharedportal.campaign.example.com"],
            target_mapping=_mapping(),
            keyword_targets=keyword_targets,
            noise_dictionary=EMPTY_NOISE,
        )

        assert index.eligible_campaign_subdomain_target("campaign.example.com") is None

    def test_multiple_strong_targets_on_campaign_subdomain_are_ambiguous(self):
        index = AttributionIndex()
        index.record_snapshot_attribution(
            api_ids=["ab12cd34", "ee55ff66"],
            all_domains=["api-ab12cd34.campaign.example.com"],
            target_mapping=_mapping(),
            keyword_targets={},
            noise_dictionary=EMPTY_NOISE,
        )

        assert index.eligible_campaign_subdomain_target("campaign.example.com") is None

    def test_registered_domain_does_not_receive_campaign_subdomain_anchor(self):
        index = AttributionIndex()
        index.record_snapshot_attribution(
            api_ids=["ab12cd34"],
            all_domains=["api-ab12cd34.example.com"],
            target_mapping=_mapping(),
            keyword_targets={},
            noise_dictionary=EMPTY_NOISE,
        )

        assert index.eligible_campaign_subdomain_target("example.com") is None

    def test_canonical_fuzzy_match_takes_precedence_over_campaign_subdomain(self):
        index = self._index_with_anchor()
        mapping = {
            "ab12cd34": SYNTHETIC,
            "ee55ff66": SYNTHETIC_COLLEGE,
        }

        result = resolve_fuzzy_attribution(
            ["ax2c34"],
            ["api-ax2c34.campaign.example.com"],
            mapping,
            EMPTY_NOISE,
            index,
        )

        assert result is not None
        assert result.method == "fuzzy_duo_id"
        assert result.target_info == SYNTHETIC


class TestCampaignSubdomainFinalizeAlert:
    def test_campaign_subdomain_inferred_alert_emails_target_without_learning_history(self):
        index = AttributionIndex()
        index.record_snapshot_attribution(
            api_ids=["ab12cd34"],
            all_domains=["api-ab12cd34.campaign.example.com"],
            target_mapping=_mapping(),
            keyword_targets={},
            noise_dictionary=EMPTY_NOISE,
        )
        domain = "portal.campaign.example.com"

        with (
            patch.object(state.state, "target_mapping", _mapping()),
            patch.object(state.state, "keyword_targets", {}),
            patch.object(state.state, "noise_dictionary", EMPTY_NOISE),
            patch.object(state.state, "attribution_index", index),
            patch("ct_watcher.processor.send_automated_target_email") as send_email,
            patch("ct_watcher.processor._dispatch_alert") as dispatch_alert,
            patch("ct_watcher.processor.check_duo_hostnames", return_value={}),
        ):
            send_email.return_value = EmailSendStatus("sent", "test")
            _finalize_alert(
                _AlertMetadata(
                    domain=domain,
                    all_domains=[domain],
                    not_before=None,
                    is_known_attacker=True,
                    registrar=None,
                    is_cloudflare=True,
                    nameservers_list=[],
                    all_ips=[],
                    non_cdn_ips=[],
                    confirmed_attacker_ip_matches=[],
                    reg_date=None,
                    api_ids=[],
                    api_id=None,
                    certkit_url=None,
                    sha256=None,
                    serial_number=None,
                    issuer=None,
                ),
                keyword_matches=None,
            )

        assert send_email.call_count == 1
        email_call = send_email.call_args.kwargs
        assert email_call["target_info"] == SYNTHETIC
        assert email_call["fuzzy_attribution"].method == CAMPAIGN_SUBDOMAIN_METHOD

        alert = dispatch_alert.call_args.args[0]
        assert alert.target_info == SYNTHETIC
        assert alert.fuzzy_attribution.method == CAMPAIGN_SUBDOMAIN_METHOD
        assert index.alias_identities("portal") == frozenset()
        assert index.label_identities("portal") == frozenset()
