#!/usr/bin/env python3
"""Check known attacker domains for expiration and re-registration.

Usage:
    python expiry_checker.py              # check all domains, move expired ones
    python expiry_checker.py --dry-run    # preview only, no file changes
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from typing import List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ct_watcher.rdap import get_domain_status_details
from ct_watcher.registration_history import (
    load_recorded_registrations,
    parse_registration_time,
    registration_is_newer,
)
from ct_watcher.config import (
    ALERTS_CSV_FILE,
    EARLY_WARNINGS_CSV_FILE,
    EXPIRED_DOMAINS_FILE,
    KNOWN_DOMAINS_FILE,
    PathInput,
    ensure_dirs,
)
from ct_watcher.utils import get_base_domain


def _parse_date(raw: str | None) -> datetime | None:
    """Parse an ISO 8601 or YYYY-MM-DD date string to a timezone-aware datetime."""
    if not raw:
        return None
    raw = raw.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _read_domains(filepath: PathInput) -> list[Tuple[str, str]]:
    """Read a defanged domain file, return [(un_defanged, defanged)].

    Skips comments (``#``) and blank lines.
    """
    entries = []
    if not os.path.exists(filepath):
        return entries
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            defanged = line
            un_defanged = line.replace("[.]", ".").replace("[dot]", ".").lower()
            entries.append((un_defanged, defanged))
    return entries


def _write_domains(filepath: PathInput, domains: List[str]) -> None:
    """Write a list of defanged domains to a file."""
    with open(filepath, "w") as f:
        if domains:
            for d in domains:
                f.write(f"{d}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Check known attacker domains for expiration")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview results without modifying files",
    )
    args = parser.parse_args()

    ensure_dirs()

    entries = _read_domains(KNOWN_DOMAINS_FILE)
    if not entries:
        print(f"[*] No domains found in {KNOWN_DOMAINS_FILE}")
        return

    recorded = load_recorded_registrations(ALERTS_CSV_FILE, EARLY_WARNINGS_CSV_FILE)
    now = datetime.now(timezone.utc)

    active: List[Tuple[str, str, str]] = []
    expired: List[Tuple[str, str]] = []
    available: List[Tuple[str, str]] = []
    unknown: List[Tuple[str, str]] = []
    reregistered: List[Tuple[str, str, str, str]] = []
    no_recorded_date: List[Tuple[str, str]] = []

    for i, (un_defanged, defanged) in enumerate(entries, 1):
        print(f"\r[~] Checking {i}/{len(entries)}: {un_defanged}   ", end="", flush=True)
        status, reg_date_raw, exp_date_raw = get_domain_status_details(un_defanged)

        if status not in {"registered", "available"}:
            unknown.append((un_defanged, defanged))
            continue

        base_domain = get_base_domain(un_defanged)
        recorded_date = recorded.get(base_domain)
        if recorded_date is None:
            no_recorded_date.append((un_defanged, defanged))
        if status == "available":
            available.append((un_defanged, defanged))
            continue

        current_registration = parse_registration_time(reg_date_raw)
        if reg_date_raw and current_registration is None:
            unknown.append((un_defanged, defanged))
            continue
        if (
            recorded_date is not None
            and current_registration is not None
            and registration_is_newer(current_registration, recorded_date)
        ):
            reregistered.append(
                (un_defanged, defanged, current_registration.raw, recorded_date.raw)
            )
            continue

        exp_dt = _parse_date(exp_date_raw)
        if exp_dt is None:
            unknown.append((un_defanged, defanged))
        elif exp_dt <= now:
            expired.append((un_defanged, defanged))
        else:
            remain = (exp_dt - now).days
            active.append((un_defanged, defanged, f"{exp_dt.strftime('%Y-%m-%d')} ({remain}d)"))

    print("\n")

    defanged_expired = [d[1] for d in expired]
    defanged_available = [d[1] for d in available]
    defanged_reregistered = [d[1] for d in reregistered]
    moved = set(defanged_expired + defanged_available + defanged_reregistered)
    newly_moved = [defanged for _d, defanged in entries if defanged in moved]

    old_expired = [d[1] for d in _read_domains(EXPIRED_DOMAINS_FILE)]
    combined_expired = list(old_expired)
    seen_expired = set(old_expired)
    for domain in newly_moved:
        if domain not in seen_expired:
            combined_expired.append(domain)
            seen_expired.add(domain)

    if active:
        print(f"ACTIVE ({len(active)}):")
        for d, orig, exp_str in active:
            print(f"  {orig}  → expires {exp_str}")
        print()

    if reregistered:
        print(f"RE-REGISTERED ({len(reregistered)}) — registration date is newer:")
        for _d, orig, current, previous in reregistered:
            print(f"  {orig}  → registered {current} (recorded {previous})")
        print()

    if no_recorded_date:
        print(f"NO RECORDED DATE ({len(no_recorded_date)}) — re-registration check skipped:")
        for _d, orig in no_recorded_date:
            print(f"  {orig}")
        print()

    if expired:
        print(f"EXPIRED ({len(expired)}):")
        for d, orig in expired:
            print(f"  {orig}")
        print()

    if available:
        print(f"AVAILABLE ({len(available)}) — no longer registered:")
        for d, orig in available:
            print(f"  {orig}")
        print()

    if unknown:
        print(f"UNKNOWN ({len(unknown)}) — lookup failed:")
        for d, orig in unknown:
            print(f"  {orig}")
        print()

    keeps = [defanged for _d, defanged in entries if defanged not in moved]

    if newly_moved:
        print(f"→ {len(newly_moved)} domains will be moved to {EXPIRED_DOMAINS_FILE}")
        print(f"→ {len(keeps)} domains remain in {KNOWN_DOMAINS_FILE}")
        print(f"→ {len(combined_expired)} total in {EXPIRED_DOMAINS_FILE}")
    else:
        print("→ No domains to move.")

    if args.dry_run:
        print("\n[*] --dry-run: no files modified.")
        return

    if newly_moved:
        _write_domains(EXPIRED_DOMAINS_FILE, combined_expired)
        _write_domains(KNOWN_DOMAINS_FILE, keeps)
        print("\n[*] Done. Restart the watcher for changes to take effect.")
    else:
        print("\n[*] No changes needed.")


if __name__ == "__main__":
    main()
