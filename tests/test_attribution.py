import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.attribution import (
    damerau_levenshtein,
    lcs_ratio,
    resolve_canonical_duo_id,
)
from ct_watcher.models import NoiseDictionary

EMPTY_NOISE = NoiseDictionary(frozenset(), ())


def _target_mapping():
    return {
        "aa11bb22": {
            "name": "Example Coastal University",
            "email": "security@coastal.example.test",
        },
        "cc33dd44": {
            "name": "Example Plains College",
            "email": "security@plains.example.test",
        },
        "ee55ff66": {
            "name": "Example Northern University",
            "email": "security@northern.example.test",
        },
        "ff77aa88": {
            "name": "Example Southern Institute",
            "email": "security@southern.example.test",
        },
    }


class TestSimilarity:
    def test_damerau_levenshtein_basic_edits(self):
        assert damerau_levenshtein("abc", "abc") == 0
        assert damerau_levenshtein("abc", "ab") == 1
        assert damerau_levenshtein("abc", "adc") == 1
        assert damerau_levenshtein("kitten", "sitting") == 3

    def test_damerau_levenshtein_adjacent_transposition(self):
        assert damerau_levenshtein("ab", "ba") == 1
        assert damerau_levenshtein("abcd", "abdc") == 1

    def test_lcs_ratio(self):
        assert lcs_ratio("aabb22", "aa11bb22") == pytest.approx(12 / 14)
        assert lcs_ratio("abc", "abc") == 1.0
        assert lcs_ratio("abc", "xyz") == 0.0
        assert lcs_ratio("", "") == 1.0
        assert lcs_ratio("abc", "") == 0.0


class TestCanonicalDuoAttribution:
    def test_mangled_id_is_high_confidence(self):
        result = resolve_canonical_duo_id(["aabb22"], _target_mapping(), EMPTY_NOISE)

        assert result is not None
        assert result.confidence == "high"
        assert result.method == "fuzzy_duo_id"
        assert result.target_info["name"] == "Example Coastal University"
        assert result.target_info["email"] == "security@coastal.example.test"
        assert result.watch_key == "aa11bb22"
        assert result.observed_id == "aabb22"
        assert len(result.evidence) == 1
        assert "`aabb22`" in result.evidence[0]
        assert "`aa11bb22`" in result.evidence[0]
        assert "edit distance 2" in result.evidence[0]

    @pytest.mark.parametrize("observed_id", ["c33dd44", "ccdd44"])
    def test_deletion_variants_are_high_confidence(self, observed_id):
        result = resolve_canonical_duo_id([observed_id], _target_mapping(), EMPTY_NOISE)

        assert result is not None
        assert result.target_info["name"] == "Example Plains College"
        assert result.watch_key == "cc33dd44"
        assert result.observed_id == observed_id

    @pytest.mark.parametrize("observed_id", ["a1b2d3c4", "ax2c34"])
    def test_distance_three_variants_are_high_confidence(self, observed_id):
        mapping = {
            "ab12cd34": {
                "name": "Example Synthetic University",
                "email": "security@synthetic.example.test",
            }
        }

        result = resolve_canonical_duo_id([observed_id], mapping, EMPTY_NOISE)

        assert result is not None
        assert result.confidence == "high"
        assert result.method == "fuzzy_duo_id"
        assert result.target_info["name"] == "Example Synthetic University"
        assert result.watch_key == "ab12cd34"
        assert result.observed_id == observed_id
        assert "edit distance 3" in result.evidence[0]

    @pytest.mark.parametrize("observed_id", ["ab16c43", "ca1cd346"])
    def test_variants_outside_canonical_thresholds_are_rejected(self, observed_id):
        mapping = {
            "ab12cd34": {
                "name": "Example Synthetic University",
                "email": "security@synthetic.example.test",
            }
        }

        assert resolve_canonical_duo_id([observed_id], mapping, EMPTY_NOISE) is None

    def test_distance_three_near_tie_is_ambiguous(self):
        mapping = {
            "ab12cd34": {
                "name": "Example Synthetic University",
                "email": "security@synthetic.example.test",
            },
            "ab12ce34": {
                "name": "Example Synthetic College",
                "email": "security@synthetic-college.example.test",
            },
        }

        assert resolve_canonical_duo_id(["ax2c34"], mapping, EMPTY_NOISE) is None

    def test_observed_id_is_normalized(self):
        result = resolve_canonical_duo_id([" AABB22 "], _target_mapping(), EMPTY_NOISE)

        assert result is not None
        assert result.observed_id == "aabb22"

    def test_multiple_observed_ids_can_support_same_target(self):
        result = resolve_canonical_duo_id(["aabb22", "aa11bb23"], _target_mapping(), EMPTY_NOISE)

        assert result is not None
        assert result.target_info["email"] == "security@coastal.example.test"
        assert len(result.evidence) == 2

    def test_canonical_ids_for_same_target_do_not_create_ambiguity(self):
        mapping = {
            "aa11bb22": {"name": "Example University", "email": "security@example.test"},
            "aa11bb23": {"name": "Example University", "email": "security@example.test"},
        }

        result = resolve_canonical_duo_id(["aabb22"], mapping, EMPTY_NOISE)

        assert result is not None
        assert result.target_info["email"] == "security@example.test"

    def test_near_tie_is_ambiguous(self):
        mapping = {
            "cc33dd44": {"name": "Example Target A", "email": "a@example.test"},
            "cc33dd45": {"name": "Example Target B", "email": "b@example.test"},
        }

        assert resolve_canonical_duo_id(["cc33dd46"], mapping, EMPTY_NOISE) is None

    def test_multiple_observed_ids_for_different_targets_are_ambiguous(self):
        result = resolve_canonical_duo_id(["aabb22", "c33dd44"], _target_mapping(), EMPTY_NOISE)

        assert result is None

    def test_short_observed_id_is_not_fuzzy_matched(self):
        mapping = {"zz11qq2": {"name": "Example University", "email": "security@example.test"}}

        assert resolve_canonical_duo_id(["zzqq2"], mapping, EMPTY_NOISE) is None

    def test_noise_id_is_not_fuzzy_matched(self):
        noise = NoiseDictionary(frozenset({"aabb22"}), ())

        assert resolve_canonical_duo_id(["aabb22"], _target_mapping(), noise) is None

    def test_date_like_id_is_not_fuzzy_matched(self):
        mapping = {"20261219": {"name": "Example University", "email": "security@example.test"}}

        assert resolve_canonical_duo_id(["20261218"], mapping, EMPTY_NOISE) is None

    def test_exact_id_is_left_to_direct_matching(self):
        assert resolve_canonical_duo_id(["aa11bb22"], _target_mapping(), EMPTY_NOISE) is None

    def test_empty_inputs_return_none(self):
        assert resolve_canonical_duo_id([], _target_mapping(), EMPTY_NOISE) is None
        assert resolve_canonical_duo_id(["aabb22"], {}, EMPTY_NOISE) is None
