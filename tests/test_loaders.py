import csv
import json
import sys
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.loaders import (
    load_discord_email_template,
    load_recent_alerted_certificates,
    load_target_mapping,
)
from ct_watcher.logger import _COLUMNS


def _write_targets(tmp_path, mapping):
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(mapping))
    return str(path)


class TestLoadDiscordEmailTemplate:
    def test_reads_template_content(self, tmp_path):
        path = tmp_path / "discord_email_template.txt"
        path.write_text("Discord body\n{IOCS_LIST}")

        assert load_discord_email_template(path) == "Discord body\n{IOCS_LIST}"

    def test_preserves_empty_template(self, tmp_path):
        path = tmp_path / "discord_email_template.txt"
        path.write_text("")

        assert load_discord_email_template(path) == ""

    def test_missing_file_returns_none(self, tmp_path):
        assert load_discord_email_template(tmp_path / "missing.txt") is None

    def test_read_error_returns_none(self, tmp_path):
        path = tmp_path / "discord_email_template.txt"
        path.write_text("unreadable")

        with patch("builtins.open", side_effect=OSError("permission denied")):
            assert load_discord_email_template(path) is None


class TestLoadTargetMappingExclusions:
    def test_duo_keyword_target_carries_normalized_exclusions(self, tmp_path):
        path = _write_targets(
            tmp_path,
            {
                "1234abcd": {
                    "name": "Example Org",
                    "email": "test@example.edu",
                    "keywords": ["acme", "sample"],
                    "exclude_domains": ["EXAMPLE.EDU."],
                }
            },
        )

        duo_targets, keyword_targets = load_target_mapping(path)

        assert duo_targets["1234abcd"]["name"] == "Example Org"
        assert keyword_targets["acme"]["exclude_domains"] == ["example.edu"]
        assert keyword_targets["acme"]["keywords"] == ["acme", "sample"]

    def test_explicit_keyword_target_carries_exclusions(self, tmp_path):
        path = _write_targets(
            tmp_path,
            {
                "example": {
                    "type": "keyword",
                    "name": "Example Org",
                    "email": "test@example.edu",
                    "keywords": [" acme "],
                    "exclude_domains": ["example.edu", "example.org"],
                }
            },
        )

        _, keyword_targets = load_target_mapping(path)

        assert keyword_targets["example"]["keywords"] == ["acme"]
        assert keyword_targets["example"]["exclude_domains"] == [
            "example.edu",
            "example.org",
        ]

    def test_explicit_keyword_target_without_keywords_allows_exclusions(self, tmp_path):
        path = _write_targets(
            tmp_path,
            {
                "example": {
                    "type": "keyword",
                    "name": "Example Org",
                    "email": "test@example.edu",
                    "exclude_domains": ["example.edu"],
                }
            },
        )

        _, keyword_targets = load_target_mapping(path)

        assert keyword_targets["example"]["exclude_domains"] == ["example.edu"]
        assert "keywords" not in keyword_targets["example"]

    @pytest.mark.parametrize(
        "entry",
        [
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": ["acme"],
                "exclude_domains": "example.edu",
            },
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": ["acme"],
                "exclude_domains": [123],
            },
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": ["acme"],
                "exclude_domains": [""],
            },
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": ["acme"],
                "exclude_domains": ["*.example.edu"],
            },
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": ["acme"],
                "exclude_domains": ["https://example.edu"],
            },
            {
                "name": "Bad",
                "email": "x@example.com",
                "exclude_domains": ["example.edu"],
            },
            {
                "type": "keyword",
                "name": "Bad",
                "email": "x@example.com",
                "keywords": [],
                "exclude_domains": ["example.edu"],
            },
        ],
    )
    def test_invalid_exclusion_config_raises(self, tmp_path, entry):
        path = _write_targets(tmp_path, {"bad": entry})

        with pytest.raises(ValueError):
            load_target_mapping(path)


def _write_alert_rows(path, rows, fieldnames=None):
    fieldnames = _COLUMNS if fieldnames is None else fieldnames
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, restval="")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _alert_row(timestamp, serial, issuer=None, **extra):
    row = {
        "alert_timestamp": timestamp.isoformat(),
        "serial_number": serial,
        "issuer": issuer or "",
        "email_status_details": "sent",
    }
    row.update(extra)
    return row


class TestLoadRecentAlertedCertificates:
    def test_loads_only_rows_within_window(self, tmp_path):
        path = tmp_path / "alerts.csv"
        now = datetime.now(timezone.utc)
        _write_alert_rows(
            path,
            [
                _alert_row(
                    now - timedelta(hours=3),
                    "OLD111",
                    "/C=US/O=Old CA",
                ),
                _alert_row(
                    now - timedelta(hours=1),
                    "05:ab:cd",
                    "/C=US/O=Test CA",
                ),
                _alert_row(
                    now - timedelta(minutes=1),
                    "def999",
                    "/C=US/O=Test CA",
                ),
            ],
        )

        cert_ids, serials = load_recent_alerted_certificates(str(path))

        assert cert_ids == {
            "/C=US/O=Test CA|05ABCD",
            "/C=US/O=Test CA|DEF999",
        }
        assert serials == {"05ABCD", "DEF999"}

    def test_legacy_rows_without_issuer_column_still_seed_serials(self, tmp_path):
        path = tmp_path / "alerts.csv"
        now = datetime.now(timezone.utc)
        legacy_columns = [c for c in _COLUMNS if c != "issuer"]
        row = {
            "alert_timestamp": (now - timedelta(minutes=5)).isoformat(),
            "serial_number": "05ABCD",
        }
        _write_alert_rows(path, [row], fieldnames=legacy_columns)

        cert_ids, serials = load_recent_alerted_certificates(str(path))

        assert cert_ids == set()
        assert serials == {"05ABCD"}

    def test_missing_file_returns_empty_sets(self, tmp_path):
        cert_ids, serials = load_recent_alerted_certificates(str(tmp_path / "missing.csv"))

        assert cert_ids == set()
        assert serials == set()

    def test_malformed_timestamp_raises(self, tmp_path):
        path = tmp_path / "alerts.csv"
        _write_alert_rows(
            path,
            [{"alert_timestamp": "not-a-timestamp", "serial_number": "AAAA", "issuer": "x"}],
        )

        with pytest.raises(ValueError, match="invalid alert_timestamp"):
            load_recent_alerted_certificates(str(path))

    def test_multiline_rows_and_large_tail_are_parsed(self, tmp_path):
        path = tmp_path / "alerts.csv"
        now = datetime.now(timezone.utc)
        rows = [
            _alert_row(
                now - timedelta(hours=3),
                f"OLD{i:04d}",
                "/C=US/O=Old CA",
                email_status_details="x" * 1000,
            )
            for i in range(100)
        ]
        rows.append(
            _alert_row(
                now - timedelta(minutes=1),
                "RECENT1",
                "/C=US/O=Test CA",
                email_status_details="line1\nline2",
            )
        )
        _write_alert_rows(path, rows)

        cert_ids, serials = load_recent_alerted_certificates(str(path))

        assert cert_ids == {"/C=US/O=Test CA|RECENT1"}
        assert serials == {"RECENT1"}
