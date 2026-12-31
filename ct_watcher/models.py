"""Shared data models for CT Watcher."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Tuple

CAMPAIGN_SUBDOMAIN_METHOD = "campaign_subdomain_inferred"


@dataclass(frozen=True)
class NoiseDictionary:
    """Common api-<id> words and explicit digit-suffix patterns to ignore."""

    words: FrozenSet[str]
    patterns: Tuple[re.Pattern, ...]


@dataclass(frozen=True)
class DuoCheckResult:
    """Result of checking a Duo API hostname against the invalid baseline."""

    status: str
    a_records: List[str]


@dataclass(frozen=True)
class FuzzyAttribution:
    """A proposed target attribution derived from fuzzy matching evidence."""

    target_info: Dict[str, str]
    confidence: str
    method: str
    evidence: List[str] = field(default_factory=list)
    watch_key: str | None = None
    observed_id: str | None = None


@dataclass(frozen=True)
class KeywordTargetMatch:
    """One keyword target matched by a certificate."""

    target_id: str
    target_info: Dict[str, Any]
    matched_keywords: List[str]
    match_domains: List[str]


@dataclass(frozen=True)
class EarlyWarningProfile:
    """A nameserver-pair profile for early-warning candidate checks."""

    name: str
    nameservers: FrozenSet[str]
    max_age_days: float
    batch_window_seconds: int
    min_batch_size: int
    registrars: Tuple[str, ...] | None = None


@dataclass
class AlertInfo:
    """All data gathered for a single alert, passed to notification channels."""

    domain: str
    all_domains: List[str]
    not_before: float | None
    is_known_attacker: bool
    registrar: str | None
    is_cloudflare: bool
    nameservers_list: List[str] | None
    all_ips: List[str] | None
    non_cdn_ips: List[str] | None
    confirmed_attacker_ip_matches: List[str] | None
    reg_date: str | None
    email_status_details: str
    email_status_state: str
    target_info: Dict[str, str] | None
    api_ids: List[str] = field(default_factory=list)
    certkit_url: str | None = None
    sha256: str | None = None
    serial_number: str | None = None
    issuer: str | None = None
    keyword_matches: List[KeywordTargetMatch] = field(default_factory=list)
    duo_checks: Dict[str, DuoCheckResult] = field(default_factory=dict)
    fuzzy_attribution: FuzzyAttribution | None = None
    unknown_duo_ids: List[str] = field(default_factory=list)
    reregistered: bool = False
