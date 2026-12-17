import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.attribution import AttributionIndex, resolve_fuzzy_attribution
from ct_watcher.models import FuzzyAttribution, NoiseDictionary
from ct_watcher.utils import ids_for_target

EMPTY_NOISE = NoiseDictionary(frozenset(), ())
COASTAL = {
    "name": "Example Coastal University",
    "email": "security@coastal.example.test",
}
PLAINS = {
    "name": "Example Plains College",
    "email": "security@plains.example.test",
}
NORTHERN = {
    "name": "Example Northern University",
    "email": "security@northern.example.test",
}
COASTAL_IDENTITY = "email:security@coastal.example.test"


def _row(timestamp, serial, api_ids, all_domains):
    return {
        "timestamp": timestamp,
        "serial": serial,
        "api_ids": api_ids,
        "all_domains": all_domains,
    }


def _replay(rows, target_mapping):
    """Replay alerts chronologically with live history update rules."""
    index = AttributionIndex()
    outcomes = []

    for row in sorted(rows, key=lambda row: row["timestamp"]):
        direct_targets = []
        seen_emails = set()
        for api_id in row["api_ids"]:
            if api_id not in target_mapping:
                continue
            target_info = target_mapping[api_id]
            email = target_info["email"].strip().lower()
            if email in seen_emails:
                continue
            seen_emails.add(email)
            direct_targets.append((api_id, target_info))

        if direct_targets:
            primary_id, primary_info = direct_targets[0]
            outcome = FuzzyAttribution(
                target_info=primary_info,
                confidence="direct",
                method="direct",
                watch_key=primary_id,
                observed_id=primary_id,
            )
            for _, target_info in direct_targets:
                target_api_ids = ids_for_target(
                    row["api_ids"], target_info["email"], target_mapping
                )
                index.record_attributed_alert(
                    target_api_ids,
                    row["all_domains"],
                    target_info,
                    row["serial"],
                    EMPTY_NOISE,
                )
        else:
            outcome = resolve_fuzzy_attribution(
                row["api_ids"],
                row["all_domains"],
                target_mapping,
                EMPTY_NOISE,
                index,
            )
            if outcome is not None and outcome.confidence == "high":
                index.record_attributed_alert(
                    row["api_ids"],
                    row["all_domains"],
                    outcome.target_info,
                    row["serial"],
                    EMPTY_NOISE,
                )

        outcomes.append(outcome)

    return outcomes, index


def test_mangled_id_match_includes_label_evidence():
    mapping = {"aa11bb22": COASTAL, "ee55ff66": NORTHERN}
    rows = [
        _row(
            1,
            "A1",
            ["aa11bb22"],
            [
                "api-aa11bb22.phish-one.example.test",
                "coastalshake.phish-one.example.test",
                "coastalcanvas.phish-one.example.test",
            ],
        ),
        _row(
            2,
            "A2",
            ["aa11bb22"],
            [
                "api-aa11bb22.phish-two.example.test",
                "coastalshake.phish-two.example.test",
                "coastalcanvas.phish-two.example.test",
            ],
        ),
        _row(
            3,
            "A3",
            ["aabb22"],
            [
                "api-aabb22.phish-three.example.test",
                "coastalshke.phish-three.example.test",
                "coastalcanvs.phish-three.example.test",
            ],
        ),
    ]

    outcomes, _ = _replay(rows, mapping)

    assert outcomes[0].confidence == "direct"
    assert outcomes[1].confidence == "direct"
    result = outcomes[2]
    assert result is not None
    assert result.confidence == "high"
    assert result.method == "fuzzy_duo_id"
    assert result.target_info == COASTAL
    assert len(result.evidence) == 3


def test_progressive_mangled_ids_resolve_through_history():
    mapping = {"abxypqrs": COASTAL, "ee55ff66": NORTHERN}
    rows = [
        _row(1, "A1", ["abxypqrs"], ["api-abxypqrs.phish-one.example.test"]),
        _row(2, "A2", ["abpqrs"], ["api-abpqrs.phish-two.example.test"]),
        _row(3, "A3", ["abpmzrs"], ["api-abpmzrs.phish-three.example.test"]),
    ]

    outcomes, index = _replay(rows, mapping)

    assert outcomes[0].confidence == "direct"
    assert outcomes[1].confidence == "high"
    assert outcomes[1].target_info == COASTAL
    result = outcomes[2]
    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_alias"
    assert result.target_info == COASTAL
    assert result.watch_key == "abxypqrs"
    # The medium candidate itself must not become a new alias.
    assert index.alias_identities("abpmzrs") == frozenset()


def test_weak_label_conflict_does_not_block_progressive_alias_match():
    mapping = {"abxypqrs": COASTAL, "cc33dd44": PLAINS}
    rows = [
        _row(
            1,
            "A1",
            ["cc33dd44"],
            ["api-cc33dd44.phish-one.example.test", "sdmdsm.phish-one.example.test"],
        ),
        _row(
            2,
            "A2",
            ["cc33dd44"],
            ["api-cc33dd44.phish-two.example.test", "sdmdsm.phish-two.example.test"],
        ),
        _row(3, "A3", ["abxypqrs"], ["api-abxypqrs.phish-three.example.test"]),
        _row(4, "A4", ["abpqrs"], ["api-abpqrs.phish-four.example.test"]),
        _row(
            5,
            "A5",
            ["abpmzrs"],
            ["api-abpmzrs.phish-five.example.test", "sdsdm.phish-five.example.test"],
        ),
    ]

    outcomes, _ = _replay(rows, mapping)

    assert outcomes[3].confidence == "high"
    result = outcomes[4]
    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_alias"
    assert result.target_info == COASTAL
    assert len(result.evidence) == 1


def test_future_history_is_not_used_for_earlier_alert():
    mapping = {"abxypqrs": COASTAL, "ee55ff66": NORTHERN}
    rows = [
        _row(1, "A1", ["abpmzrs"], ["api-abpmzrs.phish-one.example.test"]),
        _row(2, "A2", ["abxypqrs"], ["api-abxypqrs.phish-two.example.test"]),
        _row(3, "A3", ["abpqrs"], ["api-abpqrs.phish-three.example.test"]),
    ]

    outcomes, _ = _replay(rows, mapping)

    assert outcomes[0] is None
    assert outcomes[1].confidence == "direct"
    assert outcomes[2].confidence == "high"


def test_ambiguous_observed_id_produces_no_attribution():
    mapping = {
        "cc33dd44": {
            "name": "Example Target A",
            "email": "a@example.test",
        },
        "cc33dd45": {
            "name": "Example Target B",
            "email": "b@example.test",
        },
    }
    rows = [_row(1, "A1", ["cc33dd46"], ["api-cc33dd46.phish.example.test"])]

    outcomes, index = _replay(rows, mapping)

    assert outcomes[0] is None
    assert index.alias_items() == []
