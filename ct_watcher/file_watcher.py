"""Background file watcher for auto-reloading config files at runtime."""

import asyncio
import os

from .config import (
    KNOWN_DOMAINS_FILE,
    KNOWN_IPS_FILE,
    TARGETS_FILE,
    WATCHED_ORG_IDS_FILE,
    EMAIL_TEMPLATE_FILE,
    DISCORD_EMAIL_TEMPLATE_FILE,
    NOISE_WORDS_FILE,
    EARLY_WARNING_PROFILES_FILE,
)
from .attribution import build_attribution_index
from .state import state
from .loaders import (
    load_known_attacker_domains,
    load_known_attacker_ips,
    load_target_mapping,
    load_watched_org_ids,
    load_email_template,
    load_discord_email_template,
    load_noise_words,
    load_early_warning_profiles,
)
from .console import log

CHECK_INTERVAL = 5

_WATCHED = (
    (KNOWN_DOMAINS_FILE, "known_attacker_domains", load_known_attacker_domains, False),
    (KNOWN_IPS_FILE, "known_attacker_ips", load_known_attacker_ips, False),
    (TARGETS_FILE, None, load_target_mapping, True),
    (WATCHED_ORG_IDS_FILE, "watched_org_ids", load_watched_org_ids, False),
    (EMAIL_TEMPLATE_FILE, "email_template", load_email_template, False),
    (
        DISCORD_EMAIL_TEMPLATE_FILE,
        "discord_email_template",
        load_discord_email_template,
        False,
    ),
    (NOISE_WORDS_FILE, "noise_dictionary", load_noise_words, False),
    (EARLY_WARNING_PROFILES_FILE, "early_warning_profiles", load_early_warning_profiles, False),
)


async def start_file_watcher() -> None:
    mtimes = {}
    for filepath in (row[0] for row in _WATCHED):
        if os.path.exists(filepath):
            mtimes[filepath] = os.path.getmtime(filepath)

    while True:
        await asyncio.sleep(CHECK_INTERVAL)
        for filepath, attr, loader, is_dual in _WATCHED:
            try:
                if not os.path.exists(filepath):
                    if filepath in mtimes:
                        mtimes.pop(filepath)
                        if filepath == EARLY_WARNING_PROFILES_FILE:
                            result = await asyncio.to_thread(loader)
                            setattr(state, attr, result)
                            log("[*] Early-warning profiles removed — feature disabled")
                        elif filepath == DISCORD_EMAIL_TEMPLATE_FILE:
                            setattr(state, attr, None)
                            log("[*] Discord email template removed — using standard template")
                    continue
                new_mtime = os.path.getmtime(filepath)
                if filepath in mtimes and new_mtime <= mtimes[filepath]:
                    continue
                mtimes[filepath] = new_mtime

                if is_dual:
                    duo, kw = await asyncio.to_thread(loader)
                    state.target_mapping = duo
                    state.keyword_targets = kw
                else:
                    result = await asyncio.to_thread(loader)
                    setattr(state, attr, result)

                if is_dual or filepath == NOISE_WORDS_FILE:
                    state.attribution_index = await asyncio.to_thread(
                        build_attribution_index,
                        state.target_mapping,
                        state.keyword_targets,
                        state.noise_dictionary,
                    )
            except Exception as e:
                log(f"[!] Error reloading {filepath}: {e}")
