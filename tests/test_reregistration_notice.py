from ct_watcher import processor
from ct_watcher.apprise import build_apprise_alert
from ct_watcher.discord import build_embed
from ct_watcher.models import AlertInfo
from ct_watcher.registration_history import is_reregistered_after_recorded


def alert(**overrides):
    values = dict(
        domain="example.com",
        all_domains=["example.com"],
        not_before=None,
        is_known_attacker=True,
        registrar="Example Registrar",
        is_cloudflare=False,
        nameservers_list=[],
        all_ips=[],
        non_cdn_ips=[],
        confirmed_attacker_ip_matches=[],
        reg_date="2026-09-20T10:00:00Z",
        email_status_details="",
        email_status_state="skipped",
        target_info=None,
        reregistered=True,
    )
    values.update(overrides)
    return AlertInfo(**values)


def test_reregistered_notice_reaches_discord_and_apprise():
    item = alert()
    assert "registered again since it was listed" in str(build_embed(item))
    assert "registered again since it was listed" in build_apprise_alert(item)


def test_finalize_alert_sets_reregistered_flag(monkeypatch):
    captured = []
    monkeypatch.setattr(processor, "is_reregistered_after_recorded", lambda domain, date: True)
    monkeypatch.setattr(processor, "_dispatch_alert", captured.append)

    processor._finalize_alert(
        domain="example.com",
        all_domains=["example.com"],
        not_before=None,
        is_known_attacker=True,
        registrar="Example Registrar",
        is_cloudflare=False,
        nameservers_list=[],
        all_ips=[],
        non_cdn_ips=[],
        confirmed_attacker_ip_matches=[],
        reg_date="2026-09-20T10:00:00Z",
        api_ids=[],
        api_id=None,
        certkit_url=None,
        sha256=None,
        serial_number=None,
        matched_keywords=None,
    )

    assert len(captured) == 1
    assert captured[0].reregistered is True


def test_bad_csv_registration_date_still_sends_alert(tmp_path, monkeypatch):
    alerts = tmp_path / "alerts.csv"
    warnings = tmp_path / "early_warnings.csv"
    alerts.write_text("domain,reg_date\nexample.com,not-a-date\n")
    captured = []
    logged = []

    monkeypatch.setattr(
        processor,
        "is_reregistered_after_recorded",
        lambda domain, date: is_reregistered_after_recorded(domain, date, alerts, warnings),
    )
    monkeypatch.setattr(processor, "_dispatch_alert", captured.append)
    monkeypatch.setattr(processor, "log", logged.append)

    processor._finalize_alert(
        domain="example.com",
        all_domains=["example.com"],
        not_before=None,
        is_known_attacker=True,
        registrar="Example Registrar",
        is_cloudflare=False,
        nameservers_list=[],
        all_ips=[],
        non_cdn_ips=[],
        confirmed_attacker_ip_matches=[],
        reg_date="2026-09-20T10:00:00Z",
        api_ids=[],
        api_id=None,
        certkit_url=None,
        sha256=None,
        serial_number=None,
        matched_keywords=None,
    )

    assert len(captured) == 1
    assert captured[0].reregistered is False
    assert any("Re-registration check failed" in line for line in logged)
