"""Five-minute grouping and delivery of early-warning batches."""

from __future__ import annotations

import threading
from typing import Callable, Dict, Optional

from .console import log
from .domain_checks import is_known_attacker_domain
from .early_warning import PendingAlert
from .early_warning_delivery import dispatch_early_warning
from .state import state

ALERT_WAIT_SECONDS = 300


class EarlyWarningNotifier:
    """Coalesce matches for a batch and send one message after the wait."""

    def __init__(
        self,
        *,
        dispatch_fn: Callable[[PendingAlert], bool] = dispatch_early_warning,
        schedule_fn: Optional[Callable[[Callable[[], None], float], None]] = None,
        on_sent: Optional[Callable[[], None]] = None,
    ):
        self.dispatch_fn = dispatch_fn
        self.schedule_fn = schedule_fn or self._timer
        self.on_sent = on_sent
        self._lock = threading.Lock()
        self._pending: Dict[str, PendingAlert] = {}

    @staticmethod
    def _timer(callback: Callable[[], None], delay: float) -> None:
        timer = threading.Timer(delay, callback)
        timer.daemon = True
        timer.start()

    def handle(self, alert: PendingAlert) -> None:
        with self._lock:
            existing = self._pending.get(alert.batch_id)
            if existing is not None:
                self._pending[alert.batch_id] = existing.merged_with(alert)
                return
            self._pending[alert.batch_id] = alert
        self.schedule_fn(lambda batch_id=alert.batch_id: self.flush(batch_id), ALERT_WAIT_SECONDS)

    def flush(self, batch_id: str) -> None:
        with self._lock:
            alert = self._pending.pop(batch_id, None)
        if alert is None:
            return
        records = [
            record
            for record in alert.records
            if not is_known_attacker_domain(record.domain, state.known_attacker_domains)
        ]
        if not records:
            return
        alert = PendingAlert(alert.batch_id, alert.level, records)
        if self.dispatch_fn(alert):
            if self.on_sent is not None:
                self.on_sent()
            log(
                f"[*] Early warning sent: {alert.level} batch {alert.batch_id} "
                f"({len(records)} domain(s))"
            )
