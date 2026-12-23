import queue
from datetime import datetime, timedelta, timezone

import pytest

from ct_watcher.early_warning import EarlyWarningStore
from ct_watcher.early_warning_engine import (
    CandidateCertificate,
    EarlyWarningEngine,
    extract_candidate_domain,
)
from ct_watcher.models import EarlyWarningProfile
from ct_watcher.state import state

NOW = datetime(2026, 9, 20, 21, 0, tzinfo=timezone.utc)
NS = frozenset({"ns1.example.net", "ns2.example.net"})


def profile(**overrides):
    values = dict(
        name="test-profile",
        nameservers=NS,
        max_age_days=90,
        batch_window_seconds=300,
        min_batch_size=1,
        registrars=None,
    )
    values.update(overrides)
    return EarlyWarningProfile(**values)


def cert(domain, serial):
    return CandidateCertificate(
        domain=domain,
        not_before=NOW.timestamp(),
        issuer="Test CA",
        serial_number=serial,
        sha256="a" * 64,
    )


class Harness:
    def __init__(
        self,
        tmp_path,
        *,
        ns=None,
        ips=None,
        rdap=None,
        known_ips=None,
        profiles=None,
    ):
        self.profiles = profiles or {"test-profile": profile()}
        self.ns = ns if ns is not None else ["ns2.example.net", "ns1.example.net"]
        self.ips = ips if ips is not None else ["192.0.2.10"]
        self.rdap = (
            rdap
            if rdap is not None
            else ("Example Registrar", (NOW - timedelta(days=2)).isoformat())
        )
        self.rdap_calls = []
        self.alerts = []

        state.known_attacker_ips = set(known_ips or ())
        state.known_attacker_domains = set()
        self.engine = EarlyWarningEngine(
            store=EarlyWarningStore(tmp_path / "early_warnings.csv"),
            profiles_getter=lambda: self.profiles,
            nameservers_fn=lambda domain: (True, list(self.ns)),
            resolve_fn=lambda domain: (list(self.ips), []),
            rdap_fn=self._rdap,
            alert_handler=self.alerts.append,
            clock=lambda: NOW,
        )

    def _rdap(self, domain):
        self.rdap_calls.append(domain)
        return self.rdap

    def check(self, domain, serial):
        return self.engine.check_item(cert(domain, serial))


def test_extract_shape():
    assert extract_candidate_domain(["example.com", "*.example.com"]) == "example.com"
    assert extract_candidate_domain(["*.example.com", "example.com"]) == "example.com"
    assert extract_candidate_domain(["example.com", "www.example.com"]) is None
    assert extract_candidate_domain(["example.com", "*.example.com", "www.example.com"]) is None
    assert extract_candidate_domain(["example.com", "*.example.net"]) is None
    assert extract_candidate_domain(["example.com", "example.com"]) is None


def test_queue_shape_known_and_drop(tmp_path):
    h = Harness(tmp_path)
    leaf = {"serial_number": "1", "not_before": NOW.timestamp(), "issuer": {"aggregated": "CA"}}
    assert h.engine.enqueue_certificate(leaf, ["example.com", "*.example.com"])
    assert h.engine.queue.qsize() == 1
    assert not h.engine.enqueue_certificate(leaf, ["example.com", "www.example.com"])

    state.known_attacker_domains = {"example.com"}
    assert not h.engine.enqueue_certificate(leaf, ["example.com", "*.example.com"])
    state.known_attacker_domains = set()

    h.engine.queue = queue.Queue(maxsize=1)
    assert h.engine.enqueue_certificate(leaf, ["example.com", "*.example.com"])
    assert not h.engine.enqueue_certificate(
        {**leaf, "serial_number": "2"}, ["example.com", "*.example.com"]
    )
    stats = h.engine.snapshot_and_reset_stats()
    assert stats["drops"] == 1
    assert stats["shaped_certs"] == 4


@pytest.mark.parametrize(
    "ns,rdap_calls",
    [
        (["NS2.EXAMPLE.NET.", "ns1.example.net"], 1),
        (["ns1.example.net"], 0),
    ],
)
def test_pair_match_order_and_rdap_only_after_pair_match(tmp_path, ns, rdap_calls):
    h = Harness(tmp_path, ns=ns)
    h.check("example.com", "1")
    assert len(h.rdap_calls) == rdap_calls


def test_known_ip_is_likely_regardless_of_age_or_registrar(tmp_path):
    old = (NOW - timedelta(days=200)).isoformat()
    h = Harness(
        tmp_path,
        profiles={"test-profile": profile(registrars=("godaddy",))},
        rdap=("Example Registrar", old),
        known_ips={"192.0.2.10"},
    )
    h.check("example.com", "1")
    assert [alert.level for alert in h.alerts] == ["LIKELY"]


def test_old_registration_or_other_registrar_is_logged_not_alerted(tmp_path):
    h = Harness(tmp_path, rdap=("Example Registrar", (NOW - timedelta(days=200)).isoformat()))
    h.check("example.com", "1")
    assert h.alerts == []

    h2 = Harness(
        tmp_path / "registrar",
        profiles={"test-profile": profile(registrars=("godaddy",))},
        rdap=("Example Registrar", (NOW - timedelta(days=2)).isoformat()),
    )
    h2.check("example.net", "1")
    assert h2.alerts == []


def test_no_registrars_key_allows_any_registrar(tmp_path):
    h = Harness(tmp_path, rdap=("Any Registrar", (NOW - timedelta(days=2)).isoformat()))
    h.check("example.com", "1")
    assert [alert.level for alert in h.alerts] == ["POSSIBLE"]


def test_certificate_is_checked_once_by_issuer_and_serial(tmp_path):
    h = Harness(tmp_path)
    h.check("example.com", "ABC")
    h.check("example.com", "abc")
    stats = h.engine.snapshot_and_reset_stats()
    assert stats["ns_lookups"] == 1
    assert stats["pair_matches"] == 1


def test_candidate_does_not_change_known_domains_or_known_ips(tmp_path):
    h = Harness(tmp_path, known_ips={"192.0.2.10"})
    state.known_attacker_domains = {"known.example"}
    h.check("example.com", "1")
    assert state.known_attacker_domains == {"known.example"}
    assert state.known_attacker_ips == {"192.0.2.10"}
    assert not (tmp_path / "alerts.csv").exists()
    assert not (tmp_path / "attacker_ips.json").exists()
