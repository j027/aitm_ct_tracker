import json
import queue
import time
from datetime import datetime, timedelta, timezone

from ct_watcher import processor
from ct_watcher.early_warning import EarlyWarningStore
from ct_watcher.early_warning_engine import early_warning_engine
from ct_watcher.models import EarlyWarningProfile
from ct_watcher.state import state

NOW = datetime.now(timezone.utc)
NS = frozenset({"ns1.example.net", "ns2.example.net"})
PROFILE = EarlyWarningProfile(
    name="test-profile",
    nameservers=NS,
    max_age_days=90,
    batch_window_seconds=300,
    min_batch_size=1,
)


def message(domain, serial="AA"):
    return json.dumps(
        {
            "message_type": "certificate_update",
            "data": {
                "leaf_cert": {
                    "all_domains": [domain, f"*.{domain}"],
                    "serial_number": serial,
                    "sha256": "b" * 64,
                    "not_before": time.time(),
                    "issuer": {"aggregated": "Test CA"},
                }
            },
        }
    )


def configure_engine(monkeypatch, tmp_path, *, profiles=None, ns=None, ips=None, rdap=None):
    store = EarlyWarningStore(tmp_path / "early_warnings.csv")
    alerts = []

    monkeypatch.setattr(early_warning_engine, "store", store)
    monkeypatch.setattr(
        early_warning_engine,
        "profiles_getter",
        lambda: profiles if profiles is not None else {"test-profile": PROFILE},
    )
    monkeypatch.setattr(
        early_warning_engine,
        "nameservers_fn",
        lambda domain: (True, ns if ns is not None else ["ns2.example.net", "ns1.example.net"]),
    )
    monkeypatch.setattr(
        early_warning_engine,
        "resolve_fn",
        lambda domain: (ips if ips is not None else ["192.0.2.10"], []),
    )
    monkeypatch.setattr(
        early_warning_engine,
        "rdap_fn",
        lambda domain: (
            rdap
            if rdap is not None
            else ("Example Registrar", (NOW - timedelta(days=2)).isoformat())
        ),
    )
    monkeypatch.setattr(early_warning_engine, "alert_handler", alerts.append)
    monkeypatch.setattr(early_warning_engine, "clock", lambda: NOW)
    monkeypatch.setattr(early_warning_engine, "queue", queue.Queue(maxsize=10))
    early_warning_engine.snapshot_and_reset_stats()
    monkeypatch.setattr(processor, "early_warning_engine", early_warning_engine)
    monkeypatch.setattr(state, "early_warning_profiles", {"test-profile": PROFILE})
    monkeypatch.setattr(state, "known_attacker_domains", set())
    monkeypatch.setattr(state, "known_attacker_ips", set())
    monkeypatch.setattr(state, "keyword_targets", {})
    monkeypatch.setattr(
        processor,
        "send_automated_target_email",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("email called")),
    )
    monkeypatch.setattr(
        processor,
        "_dispatch_alert",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("normal alert called")),
    )
    return store, alerts


def test_process_message_queues_only_unknown_shape_and_drops_normally(tmp_path, monkeypatch):
    configure_engine(monkeypatch, tmp_path)
    processor.process_message(message("example.com"))
    assert early_warning_engine.queue.qsize() == 1

    processor.process_message(message("example.net", serial="BB"))
    assert early_warning_engine.queue.qsize() == 2

    state.known_attacker_domains = {"example.org"}
    processor.process_message(message("example.org", serial="CC"))
    assert early_warning_engine.queue.qsize() == 2
    assert state.known_attacker_domains == {"example.org"}

    monkeypatch.setattr(early_warning_engine, "queue", queue.Queue(maxsize=1))
    early_warning_engine.queue.put_nowait("full")
    processor.process_message(message("example.edu", serial="DD"))
    assert early_warning_engine.snapshot_and_reset_stats()["drops"] == 1


def test_process_message_then_check_keeps_known_state(tmp_path, monkeypatch):
    store, alerts = configure_engine(
        monkeypatch,
        tmp_path,
        ips=["192.0.2.10"],
        rdap=("Example Registrar", (NOW - timedelta(days=200)).isoformat()),
    )
    state.known_attacker_ips = {"192.0.2.10"}
    before_domains = set(state.known_attacker_domains)
    processor.process_message(message("example.com"))
    assert not alerts
    item = early_warning_engine.queue.get_nowait()
    early_warning_engine.check_item(item)
    assert [alert.level for alert in alerts] == ["LIKELY"]
    assert state.known_attacker_domains == before_domains
    assert state.known_attacker_ips == {"192.0.2.10"}
    assert not (tmp_path / "alerts.csv").exists()
    assert not (tmp_path / "attacker_ips.json").exists()
    assert store.path.exists()
