import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from ct_watcher.early_warning import CandidateData, EarlyWarningStore
from ct_watcher.models import EarlyWarningProfile

NOW = datetime(2026, 9, 20, 21, 0, tzinfo=timezone.utc)
NS = frozenset({"ns1.example.net", "ns2.example.net"})


def profile(**overrides):
    values = dict(
        name="test-profile",
        nameservers=NS,
        max_age_days=90,
        batch_window_seconds=300,
        min_batch_size=2,
        registrars=None,
    )
    values.update(overrides)
    return EarlyWarningProfile(**values)


def data(domain, registered, *, matched_ips=None):
    return CandidateData(
        domain=domain,
        reg_date=registered,
        registrar="Example Registrar",
        nameservers_list=sorted(NS),
        all_ips=["192.0.2.10"],
        matched_ips=matched_ips or [],
        cert_not_before=NOW.isoformat(),
        issuer="Test CA",
        serial_number="01",
        sha256="a" * 64,
    )


def recent(days=2):
    return (NOW - timedelta(days=days)).isoformat()


def test_single_possible_logged_then_completed_after_store_reload(tmp_path):
    path = tmp_path / "early_warnings.csv"
    store = EarlyWarningStore(path)
    assert (
        store.record_check(data("example.com", recent()), profile(), possible_alerts=True, now=NOW)
        is None
    )

    with open(path) as f:
        rows = list(csv.DictReader(f))
    assert [row["level"] for row in rows] == ["LOGGED"]

    reloaded = EarlyWarningStore(path)
    reloaded.load()
    alert = reloaded.record_check(
        data("example.net", recent()), profile(), possible_alerts=True, now=NOW
    )
    assert alert is not None
    assert alert.level == "POSSIBLE"
    assert {record.domain for record in alert.records} == {"example.com", "example.net"}


def test_300_seconds_grouped_and_301_separate(tmp_path):
    store = EarlyWarningStore(tmp_path / "grouped.csv")
    store.record_check(
        data("example.com", recent()), profile(min_batch_size=1), possible_alerts=True, now=NOW
    )
    grouped = store.record_check(
        data("example.net", (NOW - timedelta(days=2) + timedelta(seconds=300)).isoformat()),
        profile(min_batch_size=1),
        possible_alerts=True,
        now=NOW + timedelta(seconds=300),
    )
    store2 = EarlyWarningStore(tmp_path / "separate.csv")
    store2.record_check(
        data("example.com", recent()), profile(min_batch_size=1), possible_alerts=True, now=NOW
    )
    separate = store2.record_check(
        data("example.net", (NOW - timedelta(days=2) + timedelta(seconds=301)).isoformat()),
        profile(min_batch_size=1),
        possible_alerts=True,
        now=NOW + timedelta(seconds=301),
    )
    assert grouped is not None and separate is not None
    assert grouped.batch_id != separate.batch_id


def test_age_and_registrar_only_gate_possible_not_likely(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    old = recent(200)
    assert (
        store.record_check(data("example.com", old), profile(), possible_alerts=True, now=NOW)
        is None
    )

    store = EarlyWarningStore(tmp_path / "registrar.csv")
    assert (
        store.record_check(
            data("example.net", recent()),
            profile(registrars=("godaddy",)),
            possible_alerts=True,
            now=NOW,
        )
        is None
    )

    store = EarlyWarningStore(tmp_path / "likely.csv")
    alert = store.record_check(
        data("example.org", old, matched_ips=["192.0.2.10"]),
        profile(registrars=("godaddy",), min_batch_size=2),
        possible_alerts=True,
        now=NOW,
    )
    assert alert is not None
    assert alert.level == "LIKELY"


def test_only_possible_qualified_domains_count_toward_batch(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    store.record_check(data("example.com", recent()), profile(), possible_alerts=True, now=NOW)
    assert (
        store.record_check(
            data("example.net", recent(200)), profile(), possible_alerts=True, now=NOW
        )
        is None
    )


def test_known_ip_makes_existing_batch_likely_and_names_all(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    assert (
        store.record_check(data("example.com", recent()), profile(), possible_alerts=True, now=NOW)
        is None
    )
    assert (
        store.record_check(data("example.net", recent()), profile(), possible_alerts=True, now=NOW)
        is not None
    )
    alert = store.record_check(
        data("example.org", recent(), matched_ips=["192.0.2.10"]),
        profile(),
        possible_alerts=True,
        now=NOW,
    )
    assert alert is not None
    assert alert.level == "LIKELY"
    assert {record.domain for record in alert.records} == {
        "example.com",
        "example.net",
        "example.org",
    }


def test_pending_batch_growth_does_not_duplicate_alert_rows(tmp_path):
    path = tmp_path / "warnings.csv"
    store = EarlyWarningStore(path)
    assert (
        store.record_check(data("example.com", recent()), profile(), possible_alerts=True, now=NOW)
        is None
    )
    store.record_check(data("example.net", recent()), profile(), possible_alerts=True, now=NOW)
    store.record_check(data("example.org", recent()), profile(), possible_alerts=True, now=NOW)

    with open(path) as f:
        rows = [(row["domain"], row["level"]) for row in csv.DictReader(f)]
    assert rows == [
        ("example.com", "LOGGED"),
        ("example.com", "POSSIBLE"),
        ("example.net", "POSSIBLE"),
        ("example.org", "POSSIBLE"),
    ]


def test_possible_twice_does_not_alert_again_but_likely_upgrade_does(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    single = profile(min_batch_size=1)
    assert (
        store.record_check(
            data("example.com", recent()), single, possible_alerts=True, now=NOW
        ).level
        == "POSSIBLE"
    )
    assert (
        store.record_check(data("example.com", recent()), single, possible_alerts=True, now=NOW)
        is None
    )
    alert = store.record_check(
        data("example.com", recent(), matched_ips=["192.0.2.10"]),
        single,
        possible_alerts=True,
        now=NOW,
    )
    assert alert is not None and alert.level == "LIKELY"


def test_date_only_registration_cannot_batch(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    date_only = NOW.strftime("%Y-%m-%d")
    assert (
        store.record_check(data("example.com", date_only), profile(), possible_alerts=True, now=NOW)
        is None
    )
    assert (
        store.record_check(data("example.net", date_only), profile(), possible_alerts=True, now=NOW)
        is None
    )


def test_concurrent_domains_share_one_batch(tmp_path):
    path = tmp_path / "warnings.csv"
    store = EarlyWarningStore(path)
    domains = [f"site{i}.example.com" for i in range(7)]

    def check(domain):
        registered = (NOW - timedelta(days=2, seconds=domains.index(domain))).isoformat()
        return store.record_check(
            data(domain, registered), profile(), possible_alerts=True, now=NOW
        )

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = [result for result in pool.map(check, domains) if result is not None]

    assert results
    assert len({result.batch_id for result in results}) == 1
    largest = max(results, key=lambda result: len(result.records))
    assert {record.domain for record in largest.records} == set(domains)

    with open(path) as f:
        rows = list(csv.DictReader(f))
    assert len({row["batch_id"] for row in rows}) == 1


def test_possible_alerts_disabled_logs_only(tmp_path):
    store = EarlyWarningStore(tmp_path / "warnings.csv")
    single = profile(min_batch_size=1)
    assert (
        store.record_check(data("example.com", recent()), single, possible_alerts=False, now=NOW)
        is None
    )
