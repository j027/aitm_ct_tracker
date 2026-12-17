"""Deterministic fuzzy attribution for unresolved Duo target IDs."""

from __future__ import annotations

import csv
import os
import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import DefaultDict, Dict, FrozenSet, List, Set, Tuple

from .config import ALERTS_CSV_FILE, PathInput
from .models import FuzzyAttribution, NoiseDictionary
from .utils import is_common_word_id

MIN_OBSERVED_ID_LENGTH = 6
MAX_EDIT_DISTANCE = 2
MAX_LENGTH_DIFFERENCE = 2
MIN_LCS_RATIO = 0.75
MIN_DISTANCE_MARGIN = 2


def damerau_levenshtein(a: str, b: str) -> int:
    """Return edit distance with insertions, deletions, substitutions, and swaps."""
    rows, cols = len(a) + 1, len(b) + 1
    dp = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        dp[i][0] = i
    for j in range(cols):
        dp[0][j] = j

    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[-1][-1]


def lcs_ratio(a: str, b: str) -> float:
    """Return twice the longest-common-subsequence length over both lengths."""
    if not a or not b:
        return 1.0 if a == b else 0.0

    previous = [0] * (len(b) + 1)
    for char_a in a:
        current = [0]
        for j, char_b in enumerate(b, start=1):
            if char_a == char_b:
                current.append(previous[j - 1] + 1)
            else:
                current.append(max(previous[j], current[-1]))
        previous = current

    return 2 * previous[-1] / (len(a) + len(b))


@dataclass(frozen=True)
class _Candidate:
    observed_id: str
    canonical_id: str
    target_info: Dict[str, str]
    identity: str
    distance: int
    similarity: float

    @property
    def rank(self) -> tuple:
        return (self.distance, -self.similarity, self.canonical_id)


def _target_identity(target_info: Dict[str, str]) -> str:
    email = target_info.get("email", "").strip().lower()
    if email:
        return f"email:{email}"
    return f"name:{target_info['name'].strip().lower()}"


def _candidate(
    observed_id: str, canonical_id: str, target_info: Dict[str, str]
) -> _Candidate | None:
    distance = damerau_levenshtein(observed_id, canonical_id)
    if distance > MAX_EDIT_DISTANCE:
        return None
    if abs(len(observed_id) - len(canonical_id)) > MAX_LENGTH_DIFFERENCE:
        return None

    similarity = lcs_ratio(observed_id, canonical_id)
    if similarity < MIN_LCS_RATIO:
        return None

    normalized_info = {
        "name": target_info["name"],
        "email": target_info.get("email", ""),
    }
    return _Candidate(
        observed_id=observed_id,
        canonical_id=canonical_id,
        target_info=normalized_info,
        identity=_target_identity(normalized_info),
        distance=distance,
        similarity=similarity,
    )


def _evidence(candidate: _Candidate) -> str:
    return (
        f"Observed Duo ID `{candidate.observed_id}` closely matches known Duo ID "
        f"`{candidate.canonical_id}` for {candidate.target_info['name']} "
        f"(edit distance {candidate.distance}, LCS ratio {candidate.similarity:.2f})."
    )


def resolve_canonical_duo_id(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
) -> FuzzyAttribution | None:
    """Resolve one unambiguous high-confidence fuzzy Duo target, if present.

    Exact IDs are left to the existing direct-target path. Every observed ID
    that has fuzzy candidates must resolve to the same target with a clear
    distance margin; otherwise the result is ambiguous and returns None.
    """
    candidates_by_observed: Dict[str, List[_Candidate]] = {}

    for raw_id in api_ids:
        observed_id = raw_id.strip().lower()
        if len(observed_id) < MIN_OBSERVED_ID_LENGTH:
            continue
        if observed_id in target_mapping:
            continue
        if is_common_word_id(observed_id, noise_dictionary):
            continue

        candidates = []
        for raw_canonical_id, target_info in target_mapping.items():
            canonical_id = raw_canonical_id.strip().lower()
            candidate = _candidate(observed_id, canonical_id, target_info)
            if candidate is not None:
                candidates.append(candidate)
        if candidates:
            candidates_by_observed[observed_id] = candidates

    if not candidates_by_observed:
        return None

    winners: List[_Candidate] = []
    for observed_id, candidates in candidates_by_observed.items():
        best_by_identity: Dict[str, _Candidate] = {}
        for candidate in candidates:
            existing = best_by_identity.get(candidate.identity)
            if existing is None or candidate.rank < existing.rank:
                best_by_identity[candidate.identity] = candidate

        ranked = sorted(best_by_identity.values(), key=lambda candidate: candidate.rank)
        best = ranked[0]
        if len(ranked) > 1 and ranked[1].distance < best.distance + MIN_DISTANCE_MARGIN:
            return None
        winners.append(best)

    identities = {winner.identity for winner in winners}
    if len(identities) != 1:
        return None

    primary = min(winners, key=lambda candidate: candidate.rank)
    evidence = [_evidence(winner) for winner in sorted(winners, key=lambda c: c.observed_id)]
    return FuzzyAttribution(
        target_info=primary.target_info,
        confidence="high",
        method="fuzzy_duo_id",
        evidence=evidence,
        watch_key=primary.canonical_id,
        observed_id=primary.observed_id,
    )


MIN_LABEL_LENGTH = 5
MIN_LABEL_ALERT_SUPPORT = 2


def _first_label(domain: str) -> str | None:
    normalized = domain.strip().lower().rstrip(".")
    if normalized.startswith("*."):
        normalized = normalized[2:]
    parts = normalized.split(".")
    if len(parts) < 3:
        return None
    label = parts[0]
    if not label or label == "www" or label.startswith("api-"):
        return None
    return label


def _csv_values(value: str | None) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split("|") if item.strip()]


def _normalize_target_info(target_info: Dict[str, str]) -> Dict[str, str]:
    name = target_info.get("name", "").strip()
    email = target_info.get("email", "").strip()
    if not name or not email:
        raise ValueError("Attribution history requires both target name and email")
    return {"name": name, "email": email}


class AttributionIndex:
    """Historical target aliases and label evidence from attributed alerts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._targets: Dict[str, Dict[str, str]] = {}
        self._alias_targets: DefaultDict[str, Set[str]] = defaultdict(set)
        self._label_support: DefaultDict[str, DefaultDict[str, Set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self._curated_label_targets: DefaultDict[str, Set[str]] = defaultdict(set)

    def add_curated_label(self, label: str, target_info: Dict[str, str]) -> None:
        """Register a target-specific label explicitly curated in targets.json."""
        normalized_label = label.strip().lower()
        if not normalized_label:
            raise ValueError("Curated attribution labels must not be empty")
        info = _normalize_target_info(target_info)
        identity = _target_identity(info)
        with self._lock:
            self._targets[identity] = info
            self._curated_label_targets[normalized_label].add(identity)

    def record_attributed_alert(
        self,
        api_ids: List[str],
        all_domains: List[str],
        target_info: Dict[str, str],
        alert_key: str,
        noise_dictionary: NoiseDictionary,
    ) -> None:
        """Record aliases and labels from one direct/high-confidence attribution."""
        if not alert_key.strip():
            raise ValueError("alert_key is required for distinct-alert label support")
        info = _normalize_target_info(target_info)
        identity = _target_identity(info)

        aliases = set()
        for raw_id in api_ids:
            alias = raw_id.strip().lower()
            if len(alias) < MIN_OBSERVED_ID_LENGTH:
                continue
            if is_common_word_id(alias, noise_dictionary):
                continue
            aliases.add(alias)

        labels = {label for domain in all_domains if (label := _first_label(domain))}
        with self._lock:
            self._targets[identity] = info
            for alias in aliases:
                self._alias_targets[alias].add(identity)
            for label in labels:
                self._label_support[label][identity].add(alert_key)

    def alias_items(self) -> List[Tuple[str, FrozenSet[str]]]:
        """Return a stable snapshot of observed aliases and their target identities."""
        with self._lock:
            return sorted(
                (alias, frozenset(targets)) for alias, targets in self._alias_targets.items()
            )

    def alias_identities(self, alias: str) -> FrozenSet[str]:
        with self._lock:
            return frozenset(self._alias_targets.get(alias.strip().lower(), set()))

    def label_identities(self, label: str) -> FrozenSet[str]:
        """Return all targets associated with a label, curated or historical."""
        normalized = label.strip().lower()
        with self._lock:
            identities = set(self._curated_label_targets.get(normalized, set()))
            identities.update(self._label_support.get(normalized, {}))
            return frozenset(identities)

    def eligible_label_identities(self, label: str) -> FrozenSet[str]:
        """Return targets for which a label is unique and sufficiently supported."""
        normalized = label.strip().lower()
        if len(normalized) < MIN_LABEL_LENGTH:
            return frozenset()

        with self._lock:
            curated = set(self._curated_label_targets.get(normalized, set()))
            history = self._label_support.get(normalized, {})
            identities = curated | set(history)
            if len(identities) != 1:
                return frozenset()

            identity = next(iter(identities))
            if identity in curated:
                return frozenset({identity})
            if len(history[identity]) >= MIN_LABEL_ALERT_SUPPORT:
                return frozenset({identity})
            return frozenset()

    def target_info_for(self, identity: str) -> Dict[str, str]:
        with self._lock:
            return dict(self._targets[identity])


def build_attribution_index(
    target_mapping: Dict[str, Dict[str, str]],
    keyword_targets: Dict[str, Dict],
    noise_dictionary: NoiseDictionary,
    csv_path: PathInput = ALERTS_CSV_FILE,
) -> AttributionIndex:
    """Build an attribution index from curated targets and historical alerts."""
    index = AttributionIndex()

    for target_info in target_mapping.values():
        for keyword in target_info.get("keywords", []):
            index.add_curated_label(keyword, target_info)
    for keyword_id, target_info in keyword_targets.items():
        for keyword in target_info.get("keywords", [keyword_id]):
            index.add_curated_label(keyword, target_info)

    if not os.path.exists(csv_path):
        return index

    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f, restval="")
        for row in reader:
            target_name = (row.get("target_name") or "").strip()
            target_email = (row.get("target_email") or "").strip()
            if not target_name or not target_email:
                continue

            target_info = {"name": target_name, "email": target_email}
            api_ids = _csv_values(row.get("api_ids"))
            if not api_ids:
                api_ids = _csv_values(row.get("api_id"))

            all_domains = _csv_values(row.get("all_domains"))
            if not all_domains and row.get("domain"):
                all_domains = [row["domain"]]

            alert_key = (
                (row.get("serial_number") or "").strip()
                or (row.get("sha256") or "").strip()
                or f"{row.get('alert_timestamp', '')}:{row.get('domain', '')}"
            )
            index.record_attributed_alert(
                api_ids=api_ids,
                all_domains=all_domains,
                target_info=target_info,
                alert_key=alert_key,
                noise_dictionary=noise_dictionary,
            )

    return index
