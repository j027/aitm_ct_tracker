import csv
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.attribution import AttributionIndex, build_attribution_index
from ct_watcher.models import NoiseDictionary

EMPTY_NOISE = NoiseDictionary(frozenset(), ())
COASTAL = {
    "name": "Example Coastal University",
    "email": "security@coastal.example.test",
}
PLAINS = {
    "name": "Example Plains College",
    "email": "security@plains.example.test",
}
COASTAL_IDENTITY = "email:security@coastal.example.test"
PLAINS_IDENTITY = "email:security@plains.example.test"


def _row(
    serial,
    *,
    target_name="",
    target_email="",
    api_id="",
    api_ids="",
    domain="host.phish.example.test",
    all_domains="",
):
    return {
        "alert_timestamp": "2026-01-01T00:00:00+00:00",
        "serial_number": serial,
        "sha256": "",
        "domain": domain,
        "all_domains": all_domains,
        "api_id": api_id,
        "api_ids": api_ids,
        "target_name": target_name,
        "target_email": target_email,
    }


def _write_csv(path, rows):
    fieldnames = [
        "alert_timestamp",
        "serial_number",
        "sha256",
        "domain",
        "all_domains",
        "api_id",
        "api_ids",
        "target_name",
        "target_email",
    ]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


class TestIndexLoading:
    def test_missing_csv_still_loads_curated_labels(self, tmp_path):
        mapping = {"aa11bb22": {**COASTAL, "keywords": ["coastalauth"]}}

        index = build_attribution_index(mapping, {}, EMPTY_NOISE, tmp_path / "missing.csv")

        assert index.alias_items() == []
        assert index.eligible_label_identities("coastalauth") == frozenset({COASTAL_IDENTITY})
        assert index.target_info_for(COASTAL_IDENTITY) == COASTAL

    def test_keyword_targets_load_curated_labels(self, tmp_path):
        keyword_targets = {"plains-key": {**PLAINS, "type": "keyword", "keywords": ["plainsauth"]}}

        index = build_attribution_index({}, keyword_targets, EMPTY_NOISE, tmp_path / "missing.csv")

        assert index.eligible_label_identities("plainsauth") == frozenset({PLAINS_IDENTITY})

    def test_csv_history_ignores_unresolved_rows_and_uses_api_id_fallback(self, tmp_path):
        path = tmp_path / "alerts.csv"
        rows = [
            _row(
                "A1",
                target_name=COASTAL["name"],
                target_email=COASTAL["email"],
                api_id="aa11bb22",
                all_domains=("api-aa11bb22.phish.example.test|coastalauth.phish.example.test"),
            ),
            _row(
                "A2",
                api_id="zz99yy88",
                all_domains="sharedauth.phish.example.test",
            ),
            _row(
                "A3",
                target_name=COASTAL["name"],
                target_email=COASTAL["email"],
                api_ids="aa11bb22|aa11bb23",
                all_domains=("api-aa11bb22.phish.example.test|coastalauth.phish.example.test"),
            ),
        ]
        _write_csv(path, rows)

        index = build_attribution_index({}, {}, EMPTY_NOISE, path)

        assert index.alias_identities("aa11bb22") == frozenset({COASTAL_IDENTITY})
        assert index.alias_identities("aa11bb23") == frozenset({COASTAL_IDENTITY})
        assert index.alias_identities("zz99yy88") == frozenset()
        assert index.eligible_label_identities("coastalauth") == frozenset({COASTAL_IDENTITY})
        assert index.label_identities("sharedauth") == frozenset()


class TestLabelEvidence:
    def test_unique_label_requires_two_distinct_alerts(self):
        index = AttributionIndex()
        domains = ["coastalauth.phish.example.test"]

        index.record_attributed_alert([], domains, COASTAL, "alert-1", EMPTY_NOISE)
        index.record_attributed_alert([], domains, COASTAL, "alert-1", EMPTY_NOISE)
        assert index.eligible_label_identities("coastalauth") == frozenset()

        index.record_attributed_alert([], domains, COASTAL, "alert-2", EMPTY_NOISE)
        assert index.eligible_label_identities("coastalauth") == frozenset({COASTAL_IDENTITY})

    def test_shared_label_never_returns_to_unique(self):
        index = AttributionIndex()
        domains = ["sharedauth.phish.example.test"]
        index.record_attributed_alert([], domains, COASTAL, "alert-1", EMPTY_NOISE)
        index.record_attributed_alert([], domains, COASTAL, "alert-2", EMPTY_NOISE)
        assert index.eligible_label_identities("sharedauth") == frozenset({COASTAL_IDENTITY})

        index.record_attributed_alert([], domains, PLAINS, "alert-3", EMPTY_NOISE)
        index.record_attributed_alert([], domains, COASTAL, "alert-4", EMPTY_NOISE)

        assert index.label_identities("sharedauth") == frozenset(
            {COASTAL_IDENTITY, PLAINS_IDENTITY}
        )
        assert index.eligible_label_identities("sharedauth") == frozenset()

    def test_curated_label_becomes_shared_when_history_has_another_target(self):
        index = AttributionIndex()
        index.add_curated_label("sharedauth", COASTAL)
        index.record_attributed_alert(
            [], ["sharedauth.phish.example.test"], PLAINS, "alert-1", EMPTY_NOISE
        )

        assert index.label_identities("sharedauth") == frozenset(
            {COASTAL_IDENTITY, PLAINS_IDENTITY}
        )
        assert index.eligible_label_identities("sharedauth") == frozenset()

    @pytest.mark.parametrize("label", ["login", "shibboleth"])
    def test_generic_looking_unique_labels_can_be_eligible(self, label):
        index = AttributionIndex()
        domains = [f"{label}.phish.example.test"]
        index.record_attributed_alert([], domains, COASTAL, "alert-1", EMPTY_NOISE)
        index.record_attributed_alert([], domains, COASTAL, "alert-2", EMPTY_NOISE)

        assert index.eligible_label_identities(label) == frozenset({COASTAL_IDENTITY})

    def test_short_labels_are_not_eligible(self):
        index = AttributionIndex()
        domains = ["abc.phish.example.test"]
        index.record_attributed_alert([], domains, COASTAL, "alert-1", EMPTY_NOISE)
        index.record_attributed_alert([], domains, COASTAL, "alert-2", EMPTY_NOISE)

        assert index.eligible_label_identities("abc") == frozenset()


class TestAliasEvidence:
    def test_noise_and_short_ids_are_not_indexed(self):
        noise = NoiseDictionary(frozenset({"noise1"}), ())
        index = AttributionIndex()

        index.record_attributed_alert(["noise1", "abcde", "valid1"], [], COASTAL, "alert-1", noise)

        assert index.alias_identities("noise1") == frozenset()
        assert index.alias_identities("abcde") == frozenset()
        assert index.alias_identities("valid1") == frozenset({COASTAL_IDENTITY})

    def test_date_like_ids_are_not_indexed(self):
        index = AttributionIndex()

        index.record_attributed_alert(["20261218", "valid1"], [], COASTAL, "alert-1", EMPTY_NOISE)

        assert index.alias_identities("20261218") == frozenset()
        assert index.alias_identities("valid1") == frozenset({COASTAL_IDENTITY})

    def test_invalid_target_info_fails_fast(self):
        index = AttributionIndex()
        with pytest.raises(ValueError, match="target name and email"):
            index.record_attributed_alert(
                [], [], {"name": "Example", "email": ""}, "alert-1", EMPTY_NOISE
            )

    def test_empty_alert_key_fails_fast(self):
        index = AttributionIndex()
        with pytest.raises(ValueError, match="alert_key"):
            index.record_attributed_alert([], [], COASTAL, "", EMPTY_NOISE)
