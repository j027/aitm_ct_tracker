"""Deterministic fuzzy attribution for unresolved Duo target IDs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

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
