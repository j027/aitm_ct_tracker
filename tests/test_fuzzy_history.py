import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.attribution import AttributionIndex, resolve_fuzzy_attribution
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
NORTHERN = {
    "name": "Example Northern University",
    "email": "security@northern.example.test",
}


def _seed_labels(index, labels, target_info):
    for label in labels:
        domains = [f"{label}.phish.example.test"]
        index.record_attributed_alert([], domains, target_info, f"{label}-1", EMPTY_NOISE)
        index.record_attributed_alert([], domains, target_info, f"{label}-2", EMPTY_NOISE)


def test_canonical_match_includes_corroborating_label_evidence():
    mapping = {"aa11bb22": COASTAL, "ee55ff66": NORTHERN}
    index = AttributionIndex()
    _seed_labels(index, ["coastalshake", "coastalcanvas"], COASTAL)

    result = resolve_fuzzy_attribution(
        ["aabb22"],
        [
            "api-aabb22.phish.example.test",
            "coastalshke.phish.example.test",
            "coastalcanvs.phish.example.test",
        ],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "high"
    assert result.method == "fuzzy_duo_id"
    assert result.target_info == COASTAL
    assert len(result.evidence) == 3
    assert any("`aabb22`" in entry and "`aa11bb22`" in entry for entry in result.evidence)
    assert any("`coastalshke`" in entry for entry in result.evidence)
    assert any("`coastalcanvs`" in entry for entry in result.evidence)


def test_alias_only_match_is_medium_confidence():
    mapping = {"abxypqrs": COASTAL, "ee55ff66": NORTHERN}
    index = AttributionIndex()
    index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)

    result = resolve_fuzzy_attribution(
        ["abpmzrs"],
        ["api-abpmzrs.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_alias"
    assert result.target_info == COASTAL
    assert result.watch_key == "abxypqrs"
    assert result.observed_id == "abpmzrs"
    assert "previously observed alias `abpqrs`" in result.evidence[0]


def test_label_only_match_is_medium_confidence():
    mapping = {"aa11bb22": COASTAL}
    index = AttributionIndex()
    _seed_labels(index, ["coastalshake"], COASTAL)

    result = resolve_fuzzy_attribution(
        [],
        ["coastalshke.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_label"
    assert result.target_info == COASTAL
    assert result.watch_key == "aa11bb22"
    assert result.observed_id is None


def test_shared_label_is_neutral_for_canonical_match():
    mapping = {"aa11bb22": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    _seed_labels(index, ["sharedauth"], COASTAL)
    index.record_attributed_alert(
        [], ["sharedauth.phish.example.test"], PLAINS, "shared-3", EMPTY_NOISE
    )

    result = resolve_fuzzy_attribution(
        ["aabb22"],
        ["api-aabb22.phish.example.test", "sharedauth.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "high"
    assert len(result.evidence) == 1
    assert "sharedauth" not in result.evidence[0]


def test_conflicting_unique_label_rejects_canonical_match():
    mapping = {"aa11bb22": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    _seed_labels(index, ["plainsauth"], PLAINS)

    result = resolve_fuzzy_attribution(
        ["aabb22"],
        ["api-aabb22.phish.example.test", "plainsauth.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is None


def test_weak_label_conflict_does_not_veto_canonical_match():
    mapping = {"aa11bb22": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    _seed_labels(index, ["sdmdsm"], PLAINS)

    result = resolve_fuzzy_attribution(
        ["aabb22"],
        ["api-aabb22.phish.example.test", "sdsdm.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "high"
    assert result.target_info == COASTAL
    assert len(result.evidence) == 1


def test_weak_label_conflict_does_not_veto_alias_match():
    mapping = {"abxypqrs": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)
    _seed_labels(index, ["sdmdsm"], PLAINS)

    result = resolve_fuzzy_attribution(
        ["abpmzrs"],
        ["api-abpmzrs.phish.example.test", "sdsdm.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_alias"
    assert result.target_info == COASTAL
    assert len(result.evidence) == 1


def test_strong_label_conflict_still_vetoes_alias_match():
    mapping = {"abxypqrs": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)
    _seed_labels(index, ["sdmdsm"], PLAINS)

    result = resolve_fuzzy_attribution(
        ["abpmzrs"],
        ["api-abpmzrs.phish.example.test", "sdmdsm.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is None


def test_alias_match_can_include_same_target_label_evidence():
    mapping = {"abxypqrs": COASTAL, "ee55ff66": NORTHERN}
    index = AttributionIndex()
    index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)
    _seed_labels(index, ["coastalshake"], COASTAL)

    result = resolve_fuzzy_attribution(
        ["abpmzrs"],
        ["api-abpmzrs.phish.example.test", "coastalshke.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is not None
    assert result.confidence == "medium"
    assert result.method == "fuzzy_alias"
    assert len(result.evidence) == 2
    assert "previously observed alias" in result.evidence[0]
    assert "Certificate label" in result.evidence[1]


def test_alias_seen_for_multiple_targets_is_ambiguous():
    mapping = {"abxypqrs": COASTAL, "cc33dd44": PLAINS}
    index = AttributionIndex()
    index.record_attributed_alert(["abpqrs"], [], COASTAL, "seed-1", EMPTY_NOISE)
    index.record_attributed_alert(["abpqrs"], [], PLAINS, "seed-2", EMPTY_NOISE)

    result = resolve_fuzzy_attribution(
        ["abpmzrs"],
        ["api-abpmzrs.phish.example.test"],
        mapping,
        EMPTY_NOISE,
        index,
    )

    assert result is None
