"""Deterministic fuzzy attribution for unresolved Duo target IDs."""

from __future__ import annotations

import csv
import os
import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import DefaultDict, Dict, FrozenSet, List, Set, Tuple

from .config import ALERTS_CSV_FILE, PathInput
from .models import CAMPAIGN_SUBDOMAIN_METHOD, FuzzyAttribution, NoiseDictionary
from .utils import (
    get_base_domain,
    is_common_word_id,
    is_date_like_id,
    is_ignored_api_id,
    match_keyword_targets,
)

MIN_OBSERVED_ID_LENGTH = 6
MAX_EDIT_DISTANCE = 2
MAX_LENGTH_DIFFERENCE = 2
MIN_LCS_RATIO = 0.75
MAX_CANONICAL_EDIT_DISTANCE = 3
MIN_CANONICAL_LCS_RATIO = 0.70
MIN_DISTANCE_MARGIN = 2


def extract_campaign_subdomain(host: str) -> str | None:
    """Return the immediate campaign subdomain for a hostname, if valid.

    The campaign subdomain must be a strict subdomain of the registrable base
    domain, and the hostname must be a strict subdomain of the campaign
    subdomain. For example, ``app.campaign.example.com`` returns
    ``campaign.example.com``, while ``host.example.com`` and
    ``example.com`` return None.
    """
    normalized = host.strip().lower().rstrip(".")
    if normalized.startswith("*."):
        normalized = normalized[2:]
    if not normalized or "." not in normalized:
        return None

    base = get_base_domain(normalized)
    if not base or normalized == base or not normalized.endswith("." + base):
        return None

    campaign_subdomain = normalized.split(".", 1)[1]
    if campaign_subdomain == base or not campaign_subdomain.endswith("." + base):
        return None
    return campaign_subdomain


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
    observed_id: str,
    canonical_id: str,
    target_info: Dict[str, str],
    max_distance: int = MAX_EDIT_DISTANCE,
    max_length_difference: int = MAX_LENGTH_DIFFERENCE,
    min_similarity: float = MIN_LCS_RATIO,
) -> _Candidate | None:
    distance = damerau_levenshtein(observed_id, canonical_id)
    if distance > max_distance:
        return None
    if abs(len(observed_id) - len(canonical_id)) > max_length_difference:
        return None

    similarity = lcs_ratio(observed_id, canonical_id)
    if similarity < min_similarity:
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


def _unresolved_observed_ids(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
) -> List[str]:
    observed_ids = []
    for raw_id in api_ids:
        observed_id = raw_id.strip().lower()
        if len(observed_id) < MIN_OBSERVED_ID_LENGTH:
            continue
        if observed_id in target_mapping:
            continue
        if is_ignored_api_id(observed_id, noise_dictionary, target_mapping):
            continue
        observed_ids.append(observed_id)
    return observed_ids


def _canonical_candidates(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
) -> Dict[str, List[_Candidate]]:
    candidates_by_observed: Dict[str, List[_Candidate]] = {}
    for observed_id in _unresolved_observed_ids(api_ids, target_mapping, noise_dictionary):
        candidates = []
        for raw_canonical_id, target_info in target_mapping.items():
            canonical_id = raw_canonical_id.strip().lower()
            candidate = _candidate(
                observed_id,
                canonical_id,
                target_info,
                max_distance=MAX_CANONICAL_EDIT_DISTANCE,
                min_similarity=MIN_CANONICAL_LCS_RATIO,
            )
            if candidate is not None:
                candidates.append(candidate)
        if candidates:
            candidates_by_observed[observed_id] = candidates
    return candidates_by_observed


def _select_unambiguous_winners(
    candidates_by_observed: Dict[str, List[_Candidate]],
) -> Tuple[List[_Candidate], bool]:
    """Return (winners, ambiguous). All winners share one target identity."""
    if not candidates_by_observed:
        return [], False

    winners: List[_Candidate] = []
    for candidates in candidates_by_observed.values():
        best_by_identity: Dict[str, _Candidate] = {}
        for candidate in candidates:
            existing = best_by_identity.get(candidate.identity)
            if existing is None or candidate.rank < existing.rank:
                best_by_identity[candidate.identity] = candidate

        ranked = sorted(best_by_identity.values(), key=lambda candidate: candidate.rank)
        best = ranked[0]
        if len(ranked) > 1 and ranked[1].distance < best.distance + MIN_DISTANCE_MARGIN:
            return [], True
        winners.append(best)

    if len({winner.identity for winner in winners}) != 1:
        return [], True
    return winners, False


def _attribution_from_winners(
    winners: List[_Candidate],
    confidence: str,
    method: str,
    watch_key: str | None,
    supporting_evidence: List[str] | None = None,
) -> FuzzyAttribution:
    primary = min(winners, key=lambda candidate: candidate.rank)
    evidence = [_evidence(winner) for winner in sorted(winners, key=lambda c: c.observed_id)]
    if supporting_evidence:
        evidence.extend(supporting_evidence)
    return FuzzyAttribution(
        target_info=primary.target_info,
        confidence=confidence,
        method=method,
        evidence=evidence,
        watch_key=watch_key,
        observed_id=primary.observed_id,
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
    winners, ambiguous = _select_unambiguous_winners(
        _canonical_candidates(api_ids, target_mapping, noise_dictionary)
    )
    if ambiguous or not winners:
        return None
    primary = min(winners, key=lambda candidate: candidate.rank)
    return _attribution_from_winners(
        winners,
        confidence="high",
        method="fuzzy_duo_id",
        watch_key=primary.canonical_id,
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
        self._lock = threading.RLock()
        self._targets: Dict[str, Dict[str, str]] = {}
        self._alias_targets: DefaultDict[str, Set[str]] = defaultdict(set)
        self._label_support: DefaultDict[str, DefaultDict[str, Set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self._curated_label_targets: DefaultDict[str, Set[str]] = defaultdict(set)
        self._campaign_subdomain_targets: DefaultDict[str, Dict[str, Dict[str, str]]] = defaultdict(
            dict
        )
        self._campaign_subdomain_strong: DefaultDict[str, Set[str]] = defaultdict(set)
        self._campaign_subdomain_evidence: DefaultDict[str, DefaultDict[str, Set[str]]] = (
            defaultdict(lambda: defaultdict(set))
        )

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
            if is_common_word_id(alias, noise_dictionary) or is_date_like_id(alias):
                continue
            aliases.add(alias)

        labels = {label for domain in all_domains if (label := _first_label(domain))}
        with self._lock:
            self._targets[identity] = info
            for alias in aliases:
                self._alias_targets[alias].add(identity)
            for label in labels:
                self._label_support[label][identity].add(alert_key)

    def record_snapshot_attribution(
        self,
        api_ids: List[str],
        all_domains: List[str],
        target_mapping: Dict[str, Dict[str, str]],
        keyword_targets: Dict[str, Dict],
        noise_dictionary: NoiseDictionary,
    ) -> None:
        """Derive campaign-subdomain evidence from one raw alert snapshot."""
        zones = sorted(
            {
                zone
                for domain in all_domains
                if (zone := extract_campaign_subdomain(domain)) is not None
            }
        )
        if not zones:
            return

        strong_targets = _derive_snapshot_strong_targets(api_ids, target_mapping, noise_dictionary)
        other_targets = _derive_snapshot_keyword_targets(all_domains, keyword_targets)
        if not strong_targets and not other_targets:
            return

        with self._lock:
            for zone in zones:
                for target_info, evidence in strong_targets:
                    identity = _target_identity(target_info)
                    self._campaign_subdomain_targets[zone][identity] = target_info
                    self._campaign_subdomain_strong[zone].add(identity)
                    if evidence:
                        self._campaign_subdomain_evidence[zone][identity].update(evidence)
                for target_info in other_targets:
                    identity = _target_identity(target_info)
                    self._campaign_subdomain_targets[zone].setdefault(identity, target_info)

    def eligible_campaign_subdomain_target(
        self, campaign_subdomain: str
    ) -> Tuple[Dict[str, str], str, List[str]] | None:
        """Return the sole strongly-attributed target for a campaign subdomain."""
        normalized = campaign_subdomain.strip().lower()
        with self._lock:
            targets = self._campaign_subdomain_targets.get(normalized)
            if not targets or len(targets) != 1:
                return None
            identity, target_info = next(iter(targets.items()))
            if identity not in self._campaign_subdomain_strong.get(normalized, set()):
                return None
            evidence = sorted(
                self._campaign_subdomain_evidence.get(normalized, {}).get(identity, set())
            )
            return dict(target_info), identity, evidence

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

    def eligible_label_items(self) -> List[Tuple[str, FrozenSet[str]]]:
        """Return all currently eligible labels and their unique target identity."""
        with self._lock:
            labels = set(self._curated_label_targets) | set(self._label_support)
            items = []
            for label in sorted(labels):
                identities = self.eligible_label_identities(label)
                if identities:
                    items.append((label, identities))
            return items

    def target_info_for(self, identity: str) -> Dict[str, str]:
        with self._lock:
            return dict(self._targets[identity])


def _snapshot_target_info(target_info: Dict[str, str]) -> Dict[str, str]:
    return {"name": target_info["name"], "email": target_info.get("email", "")}


def _derive_snapshot_strong_targets(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
) -> List[Tuple[Dict[str, str], List[str]]]:
    strong: Dict[str, Tuple[Dict[str, str], Set[str]]] = {}
    unresolved_ids = []
    for raw_id in api_ids:
        api_id = raw_id.strip().lower()
        if not api_id:
            continue
        if api_id in target_mapping:
            target_info = _snapshot_target_info(target_mapping[api_id])
            identity = _target_identity(target_info)
            entry = strong.setdefault(identity, (target_info, set()))
            entry[1].add(f"Duo ID `{api_id}` matches a configured target.")
        else:
            unresolved_ids.append(api_id)

    for api_id in unresolved_ids:
        result = resolve_canonical_duo_id([api_id], target_mapping, noise_dictionary)
        if result is None:
            continue
        target_info = _snapshot_target_info(result.target_info)
        identity = _target_identity(target_info)
        entry = strong.setdefault(identity, (target_info, set()))
        entry[1].update(result.evidence)

    return [(target_info, sorted(evidence)) for target_info, evidence in strong.values()]


def _derive_snapshot_keyword_targets(
    all_domains: List[str],
    keyword_targets: Dict[str, Dict],
) -> List[Dict[str, str]]:
    if not all_domains or not keyword_targets:
        return []

    matches = match_keyword_targets(all_domains, keyword_targets)
    results = []
    seen = set()
    for keyword_id in matches:
        target_info = keyword_targets.get(keyword_id)
        if not target_info:
            continue
        info = _snapshot_target_info(target_info)
        identity = _target_identity(info)
        if identity in seen:
            continue
        seen.add(identity)
        results.append(info)
    return results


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
            api_ids = _csv_values(row.get("api_ids"))
            if not api_ids:
                api_ids = _csv_values(row.get("api_id"))

            all_domains = _csv_values(row.get("all_domains"))
            if not all_domains and row.get("domain"):
                all_domains = [row["domain"]]

            index.record_snapshot_attribution(
                api_ids=api_ids,
                all_domains=all_domains,
                target_mapping=target_mapping,
                keyword_targets=keyword_targets,
                noise_dictionary=noise_dictionary,
            )

            target_name = (row.get("target_name") or "").strip()
            target_email = (row.get("target_email") or "").strip()
            if not target_name or not target_email:
                continue

            target_info = {"name": target_name, "email": target_email}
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


MAX_LABEL_EDIT_DISTANCE = 4
MAX_LABEL_LENGTH_DIFFERENCE = 4
MIN_LABEL_LCS_RATIO = 0.70


def _alias_candidates(
    api_ids: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
    attribution_index: AttributionIndex,
) -> Dict[str, List[_Candidate]]:
    candidates_by_observed: Dict[str, List[_Candidate]] = {}
    aliases = attribution_index.alias_items()
    for observed_id in _unresolved_observed_ids(api_ids, target_mapping, noise_dictionary):
        candidates = []
        for alias, identities in aliases:
            for identity in identities:
                candidate = _candidate(
                    observed_id,
                    alias,
                    attribution_index.target_info_for(identity),
                )
                if candidate is not None:
                    candidates.append(candidate)
        if candidates:
            candidates_by_observed[observed_id] = candidates
    return candidates_by_observed


def _label_candidates(
    all_domains: List[str],
    attribution_index: AttributionIndex,
) -> Dict[str, List[_Candidate]]:
    observed_labels = sorted(
        {
            label
            for domain in all_domains
            if (label := _first_label(domain)) and len(label) >= MIN_LABEL_LENGTH
        }
    )
    eligible_labels = attribution_index.eligible_label_items()
    candidates_by_observed: Dict[str, List[_Candidate]] = {}

    for observed_label in observed_labels:
        candidates = []
        for historical_label, identities in eligible_labels:
            for identity in identities:
                candidate = _candidate(
                    observed_label,
                    historical_label,
                    attribution_index.target_info_for(identity),
                    max_distance=MAX_LABEL_EDIT_DISTANCE,
                    max_length_difference=MAX_LABEL_LENGTH_DIFFERENCE,
                    min_similarity=MIN_LABEL_LCS_RATIO,
                )
                if candidate is not None:
                    candidates.append(candidate)
        if candidates:
            candidates_by_observed[observed_label] = candidates
    return candidates_by_observed


def _alias_evidence(candidate: _Candidate) -> str:
    return (
        f"Observed Duo ID `{candidate.observed_id}` closely matches previously observed "
        f"alias `{candidate.canonical_id}` for {candidate.target_info['name']} "
        f"(edit distance {candidate.distance}, LCS ratio {candidate.similarity:.2f})."
    )


def _label_evidence(candidate: _Candidate) -> str:
    return (
        f"Certificate label `{candidate.observed_id}` closely matches target-specific "
        f"label `{candidate.canonical_id}` for {candidate.target_info['name']} "
        f"(edit distance {candidate.distance}, LCS ratio {candidate.similarity:.2f})."
    )


def _label_evidence_for(winners: List[_Candidate], identity: str) -> List[str]:
    return [
        _label_evidence(winner)
        for winner in sorted(winners, key=lambda c: c.observed_id)
        if winner.identity == identity
    ]


def _watch_key_for_identity(
    identity: str,
    target_mapping: Dict[str, Dict[str, str]],
) -> str | None:
    for canonical_id in sorted(target_mapping):
        if _target_identity(target_mapping[canonical_id]) == identity:
            return canonical_id
    return None


VETO_MAX_LABEL_DISTANCE = 1
VETO_MIN_LABEL_LCS_RATIO = 0.85


def _is_strong_label_candidate(candidate: _Candidate) -> bool:
    """Return whether a label match is strong enough to veto an ID match."""
    return (
        candidate.distance <= VETO_MAX_LABEL_DISTANCE
        or candidate.similarity >= VETO_MIN_LABEL_LCS_RATIO
    )


def _has_strong_label_conflict(
    candidates_by_observed: Dict[str, List[_Candidate]],
    identity: str,
) -> bool:
    """Return whether a strong label match points to a different target."""
    return any(
        _is_strong_label_candidate(candidate) and candidate.identity != identity
        for candidates in candidates_by_observed.values()
        for candidate in candidates
    )


def resolve_fuzzy_attribution(
    api_ids: List[str],
    all_domains: List[str],
    target_mapping: Dict[str, Dict[str, str]],
    noise_dictionary: NoiseDictionary,
    attribution_index: AttributionIndex,
) -> FuzzyAttribution | None:
    """Resolve one target from canonical IDs and learned IDs using label checks.

    Canonical ID matches are high confidence. Alias-only matches are medium
    confidence. Labels only corroborate or veto ID-based matches; label-only
    similarities never attribute a target. Only strong label conflicts can veto
    an ID match; weak conflicting labels are ignored. Shared labels are excluded
    by the index.
    """
    canonical_winners, canonical_ambiguous = _select_unambiguous_winners(
        _canonical_candidates(api_ids, target_mapping, noise_dictionary)
    )
    if canonical_ambiguous:
        return None

    label_candidates = _label_candidates(all_domains, attribution_index)
    label_winners, label_ambiguous = _select_unambiguous_winners(label_candidates)

    if canonical_winners:
        identity = canonical_winners[0].identity
        if _has_strong_label_conflict(label_candidates, identity):
            return None
        primary = min(canonical_winners, key=lambda candidate: candidate.rank)
        supporting_evidence = []
        if not label_ambiguous:
            supporting_evidence = _label_evidence_for(label_winners, identity)
        return _attribution_from_winners(
            canonical_winners,
            confidence="high",
            method="fuzzy_duo_id",
            watch_key=primary.canonical_id,
            supporting_evidence=supporting_evidence,
        )

    alias_winners, alias_ambiguous = _select_unambiguous_winners(
        _alias_candidates(api_ids, target_mapping, noise_dictionary, attribution_index)
    )
    if alias_ambiguous:
        return None

    if alias_winners:
        primary = min(alias_winners, key=lambda candidate: candidate.rank)
        identity = primary.identity
        if _has_strong_label_conflict(label_candidates, identity):
            return None
        evidence = [
            _alias_evidence(winner) for winner in sorted(alias_winners, key=lambda c: c.observed_id)
        ]
        if not label_ambiguous:
            evidence.extend(_label_evidence_for(label_winners, identity))
        return FuzzyAttribution(
            target_info=primary.target_info,
            confidence="medium",
            method="fuzzy_alias",
            evidence=evidence,
            watch_key=_watch_key_for_identity(identity, target_mapping),
            observed_id=primary.observed_id,
        )

    campaign_subdomains = sorted(
        {
            campaign_subdomain
            for domain in all_domains
            if (campaign_subdomain := extract_campaign_subdomain(domain)) is not None
        }
    )
    if not campaign_subdomains:
        return None

    resolved_target: Tuple[Dict[str, str], str] | None = None
    evidence = []
    for campaign_subdomain in campaign_subdomains:
        match = attribution_index.eligible_campaign_subdomain_target(campaign_subdomain)
        if match is None:
            return None
        target_info, identity, supporting_evidence = match
        if resolved_target is None:
            resolved_target = (target_info, identity)
        elif resolved_target[1] != identity:
            return None
        evidence.append(
            f"Campaign subdomain `{campaign_subdomain}` has a single strong prior attribution"
            f" to {target_info['name']}."
        )
        for item in supporting_evidence:
            if item not in evidence:
                evidence.append(item)

    target_info, identity = resolved_target
    if _has_strong_label_conflict(label_candidates, identity):
        return None
    if not label_ambiguous:
        for item in _label_evidence_for(label_winners, identity):
            if item not in evidence:
                evidence.append(item)

    return FuzzyAttribution(
        target_info=target_info,
        confidence="high",
        method=CAMPAIGN_SUBDOMAIN_METHOD,
        evidence=evidence,
        watch_key=_watch_key_for_identity(identity, target_mapping),
        observed_id=None,
    )
