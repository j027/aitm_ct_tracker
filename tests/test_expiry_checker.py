import sys

from ct_watcher.registration_history import (
    is_reregistered_after_recorded,
    load_recorded_registrations,
    parse_registration_time,
    registration_is_newer,
)


def test_recorded_registration_uses_earliest_across_both_files(tmp_path):
    alerts = tmp_path / "alerts.csv"
    warnings = tmp_path / "early_warnings.csv"
    alerts.write_text("domain,reg_date\nexample.com,2024-05-01T00:00:00Z\n")
    warnings.write_text("domain,reg_date\nwww.example.com,2020-01-01T00:00:00Z\n")

    recorded = load_recorded_registrations(alerts, warnings)
    assert recorded["example.com"].raw == "2020-01-01T00:00:00Z"
    assert is_reregistered_after_recorded("example.com", "2021-01-01T00:00:00Z", alerts, warnings)
    assert not is_reregistered_after_recorded("example.com", "2020-01-01", alerts, warnings)


def test_date_only_same_day_timestamp_is_not_a_reregistration():
    recorded = parse_registration_time("2020-01-01")
    current = parse_registration_time("2020-01-01T12:00:00Z")
    assert not registration_is_newer(current, recorded)
    assert registration_is_newer(parse_registration_time("2020-01-02T00:00:00Z"), recorded)


def test_fractional_seconds_parse_with_any_digits():
    short = parse_registration_time("2026-08-28T03:09:03.0Z")
    assert short is not None
    assert short.dt == parse_registration_time("2026-08-28T03:09:03Z").dt

    long = parse_registration_time("2026-08-28T03:09:03.123456789+02:00")
    assert long is not None
    assert long.dt.microsecond == 123456
    assert long.dt.isoformat() == "2026-08-28T01:09:03.123456+00:00"


def test_expiry_checker_preserves_existing_domain_order(tmp_path, monkeypatch):
    import expiry_checker

    known = tmp_path / "known_domains.txt"
    expired = tmp_path / "expired_domains.txt"
    alerts = tmp_path / "alerts.csv"
    warnings = tmp_path / "early_warnings.csv"
    known.write_text("example[.]com\nexample[.]net\nexample[.]org\nexample[.]edu\nexample[.]info\n")
    expired.write_text("old-b[.]example[.]biz\nold-a[.]example[.]co\n")
    alerts.write_text(
        "domain,reg_date\n"
        "example.com,2020-01-01\n"
        "example.net,2020-01-01\n"
        "example.org,2020-01-01\n"
        "example.info,2020-01-01\n"
    )
    warnings.write_text("domain,reg_date\n")
    states = {
        "example.com": ("registered", "2020-01-01", "2099-01-01"),
        "example.net": ("registered", "2022-01-01", "2099-01-01"),
        "example.org": ("registered", "2020-01-01", "2099-01-01"),
        "example.edu": ("registered", "2020-01-01", "2099-01-01"),
        "example.info": ("registered", "2022-01-01", "2099-01-01"),
    }
    monkeypatch.setattr(expiry_checker, "KNOWN_DOMAINS_FILE", str(known))
    monkeypatch.setattr(expiry_checker, "EXPIRED_DOMAINS_FILE", str(expired))
    monkeypatch.setattr(expiry_checker, "ALERTS_CSV_FILE", str(alerts))
    monkeypatch.setattr(expiry_checker, "EARLY_WARNINGS_CSV_FILE", str(warnings))
    monkeypatch.setattr(expiry_checker, "ensure_dirs", lambda: None)
    monkeypatch.setattr(expiry_checker, "get_domain_status_details", lambda d: states[d])
    monkeypatch.setattr(sys, "argv", ["expiry_checker.py"])

    expiry_checker.main()

    assert known.read_text().splitlines() == [
        "example[.]com",
        "example[.]org",
        "example[.]edu",
    ]
    assert expired.read_text().splitlines() == [
        "old-b[.]example[.]biz",
        "old-a[.]example[.]co",
        "example[.]net",
        "example[.]info",
    ]


def test_expiry_checker_reregistered_no_record_failed_and_dry_run(tmp_path, monkeypatch, capsys):
    import expiry_checker

    known = tmp_path / "known_domains.txt"
    expired = tmp_path / "expired_domains.txt"
    alerts = tmp_path / "alerts.csv"
    warnings = tmp_path / "early_warnings.csv"
    known.write_text(
        "rereg[.]example.com\n"
        "same[.]example.net\n"
        "failed[.]example.org\n"
        "norecord[.]example.edu\n"
        "available-no-record[.]example.org\n"
        "expired-no-record[.]example.info\n"
    )
    expired.write_text("old[.]example.com\n")
    alerts.write_text(
        "domain,reg_date\nrereg.example.com,2020-01-01T00:00:00Z\nsame.example.net,2020-01-01\n"
    )
    warnings.write_text("domain,reg_date\nrereg.example.com,2019-01-01T00:00:00Z\n")

    states = {
        "rereg.example.com": ("registered", "2022-01-01T00:00:00Z", "2099-01-01T00:00:00Z"),
        "same.example.net": ("registered", "2020-01-01T12:00:00Z", "2099-01-01T00:00:00Z"),
        "failed.example.org": ("unknown", None, None),
        "norecord.example.edu": ("registered", "2020-01-01", "2099-01-01"),
        "available-no-record.example.org": ("available", None, None),
        "expired-no-record.example.info": ("registered", "2020-01-01", "2020-01-01"),
    }
    monkeypatch.setattr(expiry_checker, "KNOWN_DOMAINS_FILE", str(known))
    monkeypatch.setattr(expiry_checker, "EXPIRED_DOMAINS_FILE", str(expired))
    monkeypatch.setattr(expiry_checker, "ALERTS_CSV_FILE", str(alerts))
    monkeypatch.setattr(expiry_checker, "EARLY_WARNINGS_CSV_FILE", str(warnings))
    monkeypatch.setattr(expiry_checker, "ensure_dirs", lambda: None)
    monkeypatch.setattr(expiry_checker, "get_domain_status_details", lambda d: states[d])

    monkeypatch.setattr(sys, "argv", ["expiry_checker.py", "--dry-run"])
    expiry_checker.main()
    assert "RE-REGISTERED" in capsys.readouterr().out
    assert set(known.read_text().splitlines()) == {
        "rereg[.]example.com",
        "same[.]example.net",
        "failed[.]example.org",
        "norecord[.]example.edu",
        "available-no-record[.]example.org",
        "expired-no-record[.]example.info",
    }
    assert expired.read_text() == "old[.]example.com\n"

    monkeypatch.setattr(sys, "argv", ["expiry_checker.py"])
    expiry_checker.main()
    out = capsys.readouterr().out
    assert "RE-REGISTERED" in out
    assert "NO RECORDED DATE" in out
    assert set(known.read_text().splitlines()) == {
        "same[.]example.net",
        "failed[.]example.org",
        "norecord[.]example.edu",
    }
    assert expired.read_text().splitlines() == [
        "old[.]example.com",
        "rereg[.]example.com",
        "available-no-record[.]example.org",
        "expired-no-record[.]example.info",
    ]
