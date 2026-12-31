"""Main entry point for CT Watcher."""

import asyncio
from .attribution import build_attribution_index
from .config import (
    DISCORD_WEBHOOK,
    APPRISE_URLS,
    DISCORD_WEBHOOK_EARLY,
    APPRISE_URLS_EARLY,
    EMAIL_ENABLED,
    SMTP_ENABLED,
    CDN_NETWORKS,
    ensure_dirs,
)
from .state import state
from .loaders import (
    load_known_attacker_domains,
    load_known_attacker_ips,
    load_target_mapping,
    load_email_template,
    load_discord_email_template,
    load_attacker_ips,
    load_watched_org_ids,
    load_noise_words,
    load_recent_alerted_certificates,
    load_early_warning_profiles,
)
from .early_warning_engine import early_warning_engine
from .early_warning_notifier import EarlyWarningNotifier
from .cdn_fetcher import load_cdn_networks, log_cdn_stats
from .websocket_client import run_websocket_client
from .console import log


def main() -> None:
    """Main entry point."""
    ensure_dirs()

    if not (DISCORD_WEBHOOK or APPRISE_URLS or (EMAIL_ENABLED and SMTP_ENABLED)):
        log("[*] No notification channels configured — alerts will be logged only")

    # Load all configuration files
    state.known_attacker_domains = load_known_attacker_domains()
    state.known_attacker_ips = load_known_attacker_ips()
    state.target_mapping, state.keyword_targets = load_target_mapping()
    state.email_template = load_email_template()
    state.discord_email_template = load_discord_email_template()
    state.attacker_ips_data = load_attacker_ips()
    state.watched_org_ids = load_watched_org_ids()
    state.noise_dictionary = load_noise_words()
    state.early_warning_profiles = load_early_warning_profiles()
    early_warning_engine.alert_handler = EarlyWarningNotifier(
        on_sent=early_warning_engine.record_alert_sent
    ).handle
    early_warning_engine.load_history()
    early_warning_engine.start()
    if state.early_warning_profiles and not (DISCORD_WEBHOOK_EARLY or APPRISE_URLS_EARLY):
        log(
            "[*] Early-warning destinations are unset — early warnings will only be "
            f"written to {early_warning_engine.store.path}"
        )

    # Seed alert deduplication from alerts written before the last restart.
    recent_cert_ids, recent_serials = load_recent_alerted_certificates()
    with state.lock:
        state.alerted_certificates.update(recent_cert_ids)
        state.alerted_serials.update(recent_serials)

    state.attribution_index = build_attribution_index(
        state.target_mapping,
        state.keyword_targets,
        state.noise_dictionary,
    )

    # Load dynamic CDN ranges
    provider_ranges, networks = load_cdn_networks()
    log_cdn_stats(provider_ranges)
    CDN_NETWORKS.extend(networks)

    # Start the WebSocket client
    asyncio.run(run_websocket_client())


if __name__ == "__main__":
    main()
