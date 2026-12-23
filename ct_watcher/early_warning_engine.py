"""Background early-warning checks, batching timer and record-only notifications."""

from __future__ import annotations

import queue
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Deque, Dict, List, Optional

from . import config
from .console import log
from .domain_checks import get_domain_info, get_nameservers, is_known_attacker_domain
from .early_warning import (
    CandidateData,
    EarlyWarningStore,
    PendingAlert,
)
from .ip_tracking import resolve_and_classify
from .models import EarlyWarningProfile
from .state import state
from .utils import get_base_domain, normalize_serial

EARLY_QUEUE_MAXSIZE = 5000
SEEN_CERTIFICATE_LIMIT = 20000


def extract_candidate_domain(all_domains: list[str]) -> Optional[str]:
    """Return the apex for an exact {apex, *.apex} SAN set, else None."""
    names = set()
    for raw in all_domains:
        if not isinstance(raw, str):
            return None
        name = raw.strip().lower().rstrip(".")
        if not name:
            return None
        names.add(name)
    if len(names) != 2:
        return None
    apexes = [name for name in names if not name.startswith("*.")]
    wildcards = [name[2:] for name in names if name.startswith("*.")]
    if len(apexes) != 1 or len(wildcards) != 1:
        return None
    apex = apexes[0]
    if apex != wildcards[0]:
        return None
    if get_base_domain(apex) != apex:
        return None
    return apex


@dataclass(frozen=True)
class CandidateCertificate:
    domain: str
    not_before: float
    issuer: str
    serial_number: str
    sha256: str


class EarlyWarningEngine:
    """Owns the bounded queue, background checks, history and pending alerts."""

    def __init__(
        self,
        *,
        store: Optional[EarlyWarningStore] = None,
        profiles_getter: Callable[[], Dict[str, EarlyWarningProfile]] = lambda: (
            state.early_warning_profiles
        ),
        nameservers_fn=get_nameservers,
        resolve_fn=resolve_and_classify,
        rdap_fn=get_domain_info,
        alert_handler: Optional[Callable[[PendingAlert], None]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self.store = store or EarlyWarningStore()
        self.profiles_getter = profiles_getter
        self.nameservers_fn = nameservers_fn
        self.resolve_fn = resolve_fn
        self.rdap_fn = rdap_fn
        self.alert_handler = alert_handler
        self.clock = clock
        self.queue: "queue.Queue[Optional[CandidateCertificate]]" = queue.Queue(
            maxsize=EARLY_QUEUE_MAXSIZE
        )
        self._seen_lock = threading.Lock()
        self._seen: set[str] = set()
        self._seen_order: Deque[str] = deque()
        self._stats_lock = threading.Lock()
        self._stats = {
            "shaped_certs": 0,
            "ns_lookups": 0,
            "pair_matches": 0,
            "alerts_sent": 0,
            "drops": 0,
        }
        self._workers: List[threading.Thread] = []
        self._stop_event = threading.Event()

    def load_history(self) -> None:
        self.store.load()

    def _count(self, key: str) -> None:
        with self._stats_lock:
            self._stats[key] += 1

    def snapshot_and_reset_stats(self) -> Dict[str, int]:
        with self._stats_lock:
            result = dict(self._stats)
            self._stats = {key: 0 for key in self._stats}
        return result

    def enqueue_certificate(self, leaf_cert: dict, all_domains: list[str]) -> bool:
        """Cheap process_message hook: shape check and non-blocking queue only."""
        if not self.profiles_getter():
            return False
        apex = extract_candidate_domain(all_domains)
        if apex is None:
            return False
        self._count("shaped_certs")
        if is_known_attacker_domain(apex, state.known_attacker_domains):
            return False
        serial = leaf_cert.get("serial_number")
        issuer = (leaf_cert.get("issuer") or {}).get("aggregated") or ""
        if not serial:
            return False
        item = CandidateCertificate(
            domain=apex,
            not_before=leaf_cert.get("not_before"),
            issuer=issuer,
            serial_number=serial,
            sha256=leaf_cert.get("sha256") or "",
        )
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            self._count("drops")
            return False
        return True

    def _claim_seen(self, item: CandidateCertificate) -> bool:
        serial = normalize_serial(item.serial_number or "")
        if not serial:
            return False
        key = f"{item.issuer}|{serial}"
        with self._seen_lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            self._seen_order.append(key)
            while len(self._seen_order) > SEEN_CERTIFICATE_LIMIT:
                old = self._seen_order.popleft()
                self._seen.discard(old)
        return True

    def record_alert_sent(self) -> None:
        self._count("alerts_sent")

    def check_item(self, item: CandidateCertificate) -> Optional[PendingAlert]:
        """Run one candidate check synchronously (workers call this)."""
        if not self._claim_seen(item):
            return None
        profiles = list(self.profiles_getter().values())
        if not profiles:
            return None
        if is_known_attacker_domain(item.domain, state.known_attacker_domains):
            return None

        self._count("ns_lookups")
        try:
            _, nameservers = self.nameservers_fn(item.domain)
        except Exception as e:
            log(f"[!] Early-warning nameserver lookup failed for {item.domain}: {e}")
            return None
        ns_set = {ns.strip().lower().rstrip(".") for ns in nameservers if ns}
        matching = [profile for profile in profiles if profile.nameservers == ns_set]
        if not matching:
            return None
        profile = sorted(matching, key=lambda p: p.name)[0]
        self._count("pair_matches")

        try:
            all_ips, _ = self.resolve_fn(item.domain)
        except Exception as e:
            log(f"[!] Early-warning DNS resolution failed for {item.domain}: {e}")
            all_ips = []
        matched_ips = sorted(set(all_ips) & state.known_attacker_ips)

        try:
            registrar, reg_date = self.rdap_fn(item.domain)
        except Exception as e:
            log(f"[!] Early-warning RDAP lookup failed for {item.domain}: {e}")
            registrar, reg_date = None, None

        not_before = item.not_before
        if isinstance(not_before, (int, float)):
            cert_time = datetime.fromtimestamp(not_before, timezone.utc).isoformat()
        else:
            cert_time = ""

        data = CandidateData(
            domain=item.domain,
            reg_date=reg_date or "",
            registrar=registrar or "",
            nameservers_list=sorted(ns_set),
            all_ips=list(all_ips or []),
            matched_ips=matched_ips,
            cert_not_before=cert_time,
            issuer=item.issuer,
            serial_number=item.serial_number,
            sha256=item.sha256,
        )
        alert = self.store.record_check(
            data,
            profile,
            possible_alerts=config.POSSIBLE_ALERTS,
            now=self.clock(),
        )
        if alert is not None and self.alert_handler is not None:
            self.alert_handler(alert)
        return alert

    def _worker(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                if item is not None:
                    self.check_item(item)
            except Exception as e:
                log(f"[!] Early-warning check failed: {e}")
            finally:
                self.queue.task_done()

    def _report_loop(self) -> None:
        while not self._stop_event.wait(3600):
            stats = self.snapshot_and_reset_stats()
            log(
                "[*] Early-warning hourly: "
                f"shaped certs={stats['shaped_certs']} "
                f"NS lookups={stats['ns_lookups']} "
                f"pair matches={stats['pair_matches']} "
                f"alerts sent={stats['alerts_sent']} "
                f"drops={stats['drops']}"
            )

    def start(self, worker_count: int = 3) -> None:
        self._stop_event.clear()
        if self._workers:
            return
        for index in range(worker_count):
            worker = threading.Thread(
                target=self._worker, name=f"early-warning-{index + 1}", daemon=True
            )
            worker.start()
            self._workers.append(worker)
        reporter = threading.Thread(
            target=self._report_loop, name="early-warning-stats", daemon=True
        )
        reporter.start()

    def stop(self) -> None:
        self._stop_event.set()
        for _ in self._workers:
            try:
                self.queue.put_nowait(None)
            except queue.Full:
                pass
        for worker in self._workers:
            worker.join(timeout=2)
        self._workers = []


early_warning_engine = EarlyWarningEngine()
