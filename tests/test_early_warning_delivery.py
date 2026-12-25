from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import requests

from ct_watcher import config
from ct_watcher.early_warning import (
    CandidateData,
    EarlyWarningRecord,
    EarlyWarningStore,
    PendingAlert,
)
from ct_watcher.early_warning_delivery import (
    build_early_warning_message,
    dispatch_early_warning,
    send_early_discord,
)
from ct_watcher.early_warning_notifier import ALERT_WAIT_SECONDS, EarlyWarningNotifier
from ct_watcher.models import EarlyWarningProfile
from ct_watcher.state import state

NOW = datetime(2026, 9, 20, 21, 0, tzinfo=timezone.utc)
NS = ["ns1.example.net", "ns2.example.net"]


def record(domain, *, matched_ips=None):
    return EarlyWarningRecord(
        alert_timestamp=NOW.isoformat(),
        level="LIKELY" if matched_ips else "POSSIBLE",
        domain=domain,
        reg_date=NOW.isoformat(),
        registrar="Example Registrar",
        nameservers_list=NS,
        all_ips=["192.0.2.10", "192.0.2.11"],
        matched_ips=matched_ips or [],
        cert_not_before=NOW.isoformat(),
        issuer="Test CA",
        serial_number="01",
        sha256="a" * 64,
        profile="test-profile",
        batch_id="batch-1",
    )


def test_message_contains_required_fields_and_marks_known_ip():
    alert = PendingAlert(
        "batch-1",
        "LIKELY",
        [
            record("example.com", matched_ips=["192.0.2.10"]),
            record("example.net"),
        ],
    )
    message = build_early_warning_message(alert)
    assert "Likely attacker domain (known IP)" in message
    assert "example[.]com" in message
    assert "Other domains in batch" not in message
    assert "Matches known attacker IP: 192.0.2.10" in message
    assert "Example Registrar" in message
    assert "ns1.example.net, ns2.example.net" in message
    assert "a" * 64 in message


def test_early_destinations_have_no_fallback(monkeypatch):
    alert = PendingAlert("batch-1", "POSSIBLE", [record("example.com")])
    calls = []
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_discord",
        lambda *args: calls.append("discord") or True,
    )
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_apprise",
        lambda *args: calls.append("apprise") or True,
    )
    monkeypatch.setattr(config, "DISCORD_WEBHOOK_EARLY", "")
    monkeypatch.setattr(config, "APPRISE_URLS_EARLY", "")
    monkeypatch.setattr(config, "DISCORD_WEBHOOK", "normal-discord")
    monkeypatch.setattr(config, "APPRISE_URLS", "normal-apprise")

    assert dispatch_early_warning(alert) is False
    assert calls == []

    monkeypatch.setattr(config, "DISCORD_WEBHOOK_EARLY", "early-discord")
    monkeypatch.setattr(config, "APPRISE_URLS_EARLY", "early-apprise")
    assert dispatch_early_warning(alert) is True
    assert calls == ["discord", "apprise"]


def test_ten_domains_are_paged_into_embed_payloads(monkeypatch):
    alert = PendingAlert(
        "batch-1",
        "POSSIBLE",
        [record(f"site{i}.example.com") for i in range(10)],
    )
    payloads = []
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_discord",
        lambda payload, url: payloads.append((payload, url)) or True,
    )

    assert dispatch_early_warning(alert, discord_url="https://example.test/hook", apprise_urls="")

    assert len(payloads) == 2
    assert all(url == "https://example.test/hook" for _, url in payloads)
    assert all(set(payload) == {"embeds"} for payload, _ in payloads)
    assert len(payloads[0][0]["embeds"]) == 10
    assert len(payloads[1][0]["embeds"]) == 2
    assert all(
        payload["embeds"][0]["footer"]["text"] == f"Early warning • Page {page_number} of 2"
        for page_number, (payload, _) in enumerate(payloads, 1)
    )

    domain_embeds = [embed for payload, _ in payloads for embed in payload["embeds"][1:]]
    assert [embed["title"] for embed in domain_embeds] == [
        f"🌐 site{i}[.]example[.]com" for i in range(10)
    ]
    for embed in domain_embeds:
        fields = {field["name"]: field["value"] for field in embed["fields"]}
        assert fields["Certificate SHA-256"] == f"```\n{'a' * 64}\n```"


def test_dispatch_sends_embeds_to_discord_and_keeps_apprise_text(monkeypatch):
    alert = PendingAlert("batch-1", "POSSIBLE", [record("example.com")])
    discord_calls = []
    apprise_calls = []
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_discord",
        lambda payload, url: discord_calls.append((payload, url)) or True,
    )
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_apprise",
        lambda message, title, urls: apprise_calls.append((message, title, urls)) or True,
    )

    assert dispatch_early_warning(
        alert,
        discord_url="https://example.test/hook",
        apprise_urls="tgram://one, json://two",
    )

    assert len(discord_calls) == 1
    payload, discord_url = discord_calls[0]
    assert discord_url == "https://example.test/hook"
    assert set(payload) == {"embeds"}
    assert payload["embeds"][0]["title"] == "⚠️ Possible attacker domain"

    assert len(apprise_calls) == 1
    message, title, urls = apprise_calls[0]
    assert title == "Possible attacker domain"
    assert urls == ["tgram://one", "json://two"]
    assert "Domain: example[.]com" in message
    assert "Matches known attacker IP" not in message


def test_failed_discord_send_is_not_counted(monkeypatch):
    alert = PendingAlert("batch-1", "POSSIBLE", [record("example.com")])
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_discord",
        lambda payload, url: False,
    )
    assert not dispatch_early_warning(
        alert, discord_url="https://example.test/hook", apprise_urls=""
    )

    sent = []
    scheduled = []
    notifier = EarlyWarningNotifier(
        dispatch_fn=lambda pending: False,
        schedule_fn=lambda callback, delay: scheduled.append(callback),
        on_sent=lambda: sent.append(True),
    )
    notifier.handle(alert)
    scheduled[0]()
    assert sent == []


def test_dispatch_fails_when_any_embed_page_fails(monkeypatch):
    alert = PendingAlert(
        "batch-1",
        "POSSIBLE",
        [record(f"site{i}.example.com") for i in range(10)],
    )
    results = iter([True, False])
    payloads = []
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.send_early_discord",
        lambda payload, url: payloads.append(payload) or next(results),
    )

    assert not dispatch_early_warning(
        alert, discord_url="https://example.test/hook", apprise_urls=""
    )
    assert len(payloads) == 2


def test_send_early_discord_posts_embed_payload(monkeypatch):
    calls = []
    payload = {"embeds": [{"title": "Test alert"}]}

    def post(url, *, json, timeout):
        calls.append((url, json, timeout))
        return SimpleNamespace(status_code=204, text="")

    monkeypatch.setattr("ct_watcher.early_warning_delivery.requests.post", post)

    assert send_early_discord(payload, "https://example.test/hook") is True
    assert calls == [("https://example.test/hook", payload, 10)]


def test_send_early_discord_rejects_http_errors(monkeypatch):
    monkeypatch.setattr(
        "ct_watcher.early_warning_delivery.requests.post",
        lambda *args, **kwargs: SimpleNamespace(status_code=400, text="invalid embed"),
    )

    assert send_early_discord({"embeds": []}, "https://example.test/hook") is False


def test_send_early_discord_handles_request_failures(monkeypatch):
    def post(*args, **kwargs):
        raise requests.exceptions.Timeout("slow webhook")

    monkeypatch.setattr("ct_watcher.early_warning_delivery.requests.post", post)

    assert send_early_discord({"embeds": []}, "https://example.test/hook") is False


def test_notifier_waits_five_minutes_and_merges_same_batch():
    scheduled = []
    sent = []
    notifier = EarlyWarningNotifier(
        dispatch_fn=lambda alert: sent.append(alert) or True,
        schedule_fn=lambda callback, delay: scheduled.append((callback, delay)),
    )
    notifier.handle(PendingAlert("batch-1", "POSSIBLE", [record("example.com")]))
    notifier.handle(PendingAlert("batch-1", "POSSIBLE", [record("example.net")]))
    assert len(scheduled) == 1
    assert scheduled[0][1] == ALERT_WAIT_SECONDS
    assert sent == []

    scheduled[0][0]()
    assert len(sent) == 1
    assert sent[0].level == "POSSIBLE"
    assert {item.domain for item in sent[0].records} == {"example.com", "example.net"}


def test_notifier_sends_separate_batches_separately():
    scheduled = []
    sent = []
    notifier = EarlyWarningNotifier(
        dispatch_fn=lambda alert: sent.append(alert) or True,
        schedule_fn=lambda callback, delay: scheduled.append(callback),
    )
    notifier.handle(PendingAlert("batch-1", "POSSIBLE", [record("example.com")]))
    notifier.handle(PendingAlert("batch-2", "POSSIBLE", [record("example.net")]))
    for callback in scheduled:
        callback()
    assert len(sent) == 2


def test_known_domain_removed_before_send():
    scheduled = []
    sent = []
    notifier = EarlyWarningNotifier(
        dispatch_fn=lambda alert: sent.append(alert) or True,
        schedule_fn=lambda callback, delay: scheduled.append(callback),
    )
    state.known_attacker_domains = set()
    notifier.handle(PendingAlert("batch-1", "POSSIBLE", [record("example.com")]))
    state.known_attacker_domains = {"example.com"}
    scheduled[0]()
    assert sent == []
    state.known_attacker_domains = set()


def _data(domain, registered, matched_ips=None):
    return CandidateData(
        domain=domain,
        reg_date=registered,
        registrar="Example Registrar",
        nameservers_list=NS,
        all_ips=["192.0.2.10"],
        matched_ips=matched_ips or [],
        cert_not_before=NOW.isoformat(),
        issuer="Test CA",
        serial_number="01",
        sha256="a" * 64,
    )


def test_one_of_three_with_known_ip_sends_one_likely_message(tmp_path):
    profile = EarlyWarningProfile(
        name="test-profile",
        nameservers=frozenset(NS),
        max_age_days=90,
        batch_window_seconds=300,
        min_batch_size=2,
    )
    recent = (NOW - timedelta(days=2)).isoformat()
    store = EarlyWarningStore(tmp_path / "early_warnings.csv")
    scheduled = []
    sent = []
    notifier = EarlyWarningNotifier(
        dispatch_fn=lambda alert: sent.append(alert) or True,
        schedule_fn=lambda callback, delay: scheduled.append(callback),
    )

    first = store.record_check(_data("example.com", recent), profile, possible_alerts=True, now=NOW)
    second = store.record_check(
        _data("example.net", recent), profile, possible_alerts=True, now=NOW
    )
    third = store.record_check(
        _data("example.org", recent, ["192.0.2.10"]),
        profile,
        possible_alerts=True,
        now=NOW,
    )
    assert first is None
    notifier.handle(second)
    notifier.handle(third)
    assert len(scheduled) == 1
    scheduled[0]()
    assert len(sent) == 1
    assert sent[0].level == "LIKELY"
    assert {item.domain for item in sent[0].records} == {
        "example.com",
        "example.net",
        "example.org",
    }
