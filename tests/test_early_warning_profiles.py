import json

import pytest

from ct_watcher.loaders import load_early_warning_profiles

NS = frozenset({"ns1.example.net", "ns2.example.net"})


def test_missing_file_disables_feature(tmp_path):
    assert load_early_warning_profiles(tmp_path / "missing.json") == {}


def test_valid_profile_and_nameserver_normalization(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text(
        json.dumps(
            {
                "test-profile": {
                    "nameservers": ["NS1.EXAMPLE.NET.", "ns2.example.net"],
                    "max_age_days": 90,
                    "batch_window_seconds": 300,
                    "min_batch_size": 2,
                }
            }
        )
    )
    loaded = load_early_warning_profiles(path)
    assert loaded["test-profile"].nameservers == NS
    assert loaded["test-profile"].registrars is None
    assert loaded["test-profile"].batch_window_seconds == 300
    assert loaded["test-profile"].min_batch_size == 2


@pytest.mark.parametrize(
    "body",
    [
        {"unknown": 1},
        {"nameservers": []},
        {"nameservers": "ns1.example.net"},
        {"max_age_days": True},
        {"max_age_days": -1},
        {"batch_window_seconds": 0},
        {"min_batch_size": 0},
        {"registrars": []},
    ],
)
def test_invalid_profile_values_raise(tmp_path, body):
    path = tmp_path / "profiles.json"
    profile = {
        "nameservers": ["ns1.example.net", "ns2.example.net"],
        "max_age_days": 90,
        "batch_window_seconds": 300,
        "min_batch_size": 2,
    }
    profile.update(body)
    path.write_text(json.dumps({"test-profile": profile}))
    with pytest.raises(ValueError):
        load_early_warning_profiles(path)


def test_empty_top_level_list_raises(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text("[]")
    with pytest.raises(ValueError):
        load_early_warning_profiles(path)
