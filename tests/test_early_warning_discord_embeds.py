from datetime import datetime, timezone

import pytest

from ct_watcher.early_warning import EarlyWarningRecord, PendingAlert
from ct_watcher.early_warning_delivery import build_early_warning_discord_payloads

NOW = datetime(2026, 9, 20, 21, 0, tzinfo=timezone.utc)
NOW_UNIX = int(NOW.timestamp())
NS = ["ns1.example.net", "ns2.example.net"]


def record(domain, **overrides):
    values = {
        "alert_timestamp": NOW.isoformat(),
        "level": "POSSIBLE",
        "domain": domain,
        "reg_date": NOW.isoformat(),
        "registrar": "Example Registrar",
        "nameservers_list": list(NS),
        "all_ips": ["192.0.2.10", "192.0.2.11"],
        "matched_ips": [],
        "cert_not_before": NOW.isoformat(),
        "issuer": "Test CA",
        "serial_number": "01",
        "sha256": "a" * 64,
        "profile": "test-profile",
        "batch_id": "batch-1",
    }
    values.update(overrides)
    return EarlyWarningRecord(**values)


def fields_by_name(embed):
    return {field["name"]: field["value"] for field in embed["fields"]}


def embed_char_count(embed):
    total = len(embed.get("title", "")) + len(embed.get("description", ""))
    footer = embed.get("footer")
    if footer is not None:
        total += len(footer.get("text", ""))
    for field in embed.get("fields", []):
        total += len(field.get("name", "")) + len(field.get("value", ""))
    return total


def assert_valid_payload(payload):
    embeds = payload["embeds"]
    assert 1 <= len(embeds) <= 10
    assert sum(embed_char_count(embed) for embed in embeds) <= 6000
    for embed in embeds:
        assert len(embed.get("title", "")) <= 256
        assert len(embed.get("description", "")) <= 4096
        assert len(embed.get("fields", [])) <= 25
        for field in embed.get("fields", []):
            assert len(field["name"]) <= 256
            assert len(field["value"]) <= 1024
        footer = embed.get("footer")
        if footer is not None:
            assert len(footer["text"]) <= 2048


def test_likely_alert_renders_header_and_matched_domain_embed():
    alert = PendingAlert(
        "batch-1",
        "LIKELY",
        [
            record(
                "evil.example",
                level="LIKELY",
                matched_ips=["192.0.2.10"],
                nameservers_list=NS,
                all_ips=["192.0.2.10", "192.0.2.11"],
            )
        ],
    )

    payloads = build_early_warning_discord_payloads(alert)

    assert len(payloads) == 1
    assert_valid_payload(payloads[0])
    header, domain = payloads[0]["embeds"]

    assert header["title"] == "🚨 Likely attacker domain (known IP)"
    assert header["description"] == (
        "At least one domain in this batch resolved to a known attacker IP."
    )
    assert header["color"] == 0xFF0000
    assert fields_by_name(header) == {
        "Profile": "test-profile",
        "Batch": "batch-1",
        "Domains": "1",
    }
    assert header["footer"]["text"] == "Early warning • Page 1 of 1"

    assert domain["title"] == "🌐 evil[.]example"
    assert domain["color"] == 0xFF0000
    fields = fields_by_name(domain)
    assert fields["Registrar"] == "Example Registrar"
    assert fields["Registered"] == f"<t:{NOW_UNIX}:R>"
    assert fields["Certificate issued"] == f"<t:{NOW_UNIX}:R>"
    assert fields["🧨 Known attacker IP match"] == "```\n192.0.2.10\n```"
    assert fields["Nameservers"] == "```\nns1.example.net\nns2.example.net\n```"
    assert fields["Resolved IPs"] == "```\n192.0.2.10\n192.0.2.11\n```"
    assert fields["Certificate SHA-256"] == f"```\n{'a' * 64}\n```"
    assert domain["footer"]["text"] == "Profile test-profile • Batch batch-1"


def test_possible_alert_uses_amber_and_omits_match_field():
    alert = PendingAlert("batch-1", "POSSIBLE", [record("maybe.example")])

    payloads = build_early_warning_discord_payloads(alert)

    header, domain = payloads[0]["embeds"]
    assert header["title"] == "⚠️ Possible attacker domain"
    assert header["description"] == "No domain in this batch resolved to a known attacker IP."
    assert header["color"] == 0xFFA500
    assert domain["color"] == 0xFFA500
    assert "🧨 Known attacker IP match" not in fields_by_name(domain)


def test_unmatched_domain_in_likely_batch_stays_amber():
    alert = PendingAlert(
        "batch-1",
        "LIKELY",
        [
            record("matched.example", matched_ips=["192.0.2.10"]),
            record("unmatched.example"),
        ],
    )

    payloads = build_early_warning_discord_payloads(alert)

    header, matched, unmatched = payloads[0]["embeds"]
    assert header["color"] == 0xFF0000
    assert matched["title"] == "🌐 matched[.]example"
    assert matched["color"] == 0xFF0000
    assert "🧨 Known attacker IP match" in fields_by_name(matched)
    assert unmatched["title"] == "🌐 unmatched[.]example"
    assert unmatched["color"] == 0xFFA500
    assert "🧨 Known attacker IP match" not in fields_by_name(unmatched)


def test_dates_and_unknown_values_have_explicit_fallbacks():
    date_only = datetime(2026, 9, 18, tzinfo=timezone.utc)
    alert = PendingAlert(
        "batch-1",
        "POSSIBLE",
        [
            record(
                "blank.example",
                reg_date="2026-09-18",
                cert_not_before="",
                registrar="",
                nameservers_list=[],
                all_ips=[],
                sha256="",
            ),
            record("raw.example", reg_date="not-a-date"),
        ],
    )

    payloads = build_early_warning_discord_payloads(alert)

    blank_fields = fields_by_name(payloads[0]["embeds"][1])
    assert blank_fields["Registered"] == f"<t:{int(date_only.timestamp())}:d>"
    assert blank_fields["Certificate issued"] == "Unknown"
    assert blank_fields["Registrar"] == "Unknown"
    assert blank_fields["Nameservers"] == "None"
    assert blank_fields["Resolved IPs"] == "None"
    assert blank_fields["Certificate SHA-256"] == "Unknown"

    raw_fields = fields_by_name(payloads[0]["embeds"][2])
    assert raw_fields["Registered"] == "not-a-date"


def test_ten_domains_page_at_nine_records_with_repeated_headers():
    alert = PendingAlert(
        "batch-1",
        "POSSIBLE",
        [record(f"site{i}.example.com") for i in range(10)],
    )

    payloads = build_early_warning_discord_payloads(alert)

    assert len(payloads) == 2
    assert len(payloads[0]["embeds"]) == 10
    assert len(payloads[1]["embeds"]) == 2
    for payload in payloads:
        assert_valid_payload(payload)
        header = payload["embeds"][0]
        assert header["title"] == "⚠️ Possible attacker domain"
        assert fields_by_name(header)["Domains"] == "10"

    assert payloads[0]["embeds"][0]["footer"]["text"] == "Early warning • Page 1 of 2"
    assert payloads[1]["embeds"][0]["footer"]["text"] == "Early warning • Page 2 of 2"

    titles = [embed["title"] for payload in payloads for embed in payload["embeds"][1:]]
    assert titles == [f"🌐 site{i}[.]example[.]com" for i in range(10)]


def test_character_budget_splits_batch_without_dropping_records():
    records = [
        record(
            f"long{i}.example",
            nameservers_list=[f"ns{j}.long{i}.example" for j in range(50)],
            all_ips=[f"192.0.2.{j}" for j in range(1, 51)],
        )
        for i in range(8)
    ]
    alert = PendingAlert("batch-1", "POSSIBLE", records)

    payloads = build_early_warning_discord_payloads(alert)

    assert len(payloads) > 1
    for page_number, payload in enumerate(payloads, 1):
        assert_valid_payload(payload)
        header = payload["embeds"][0]
        assert header["title"] == "⚠️ Possible attacker domain"
        assert header["footer"]["text"] == (
            f"Early warning • Page {page_number} of {len(payloads)}"
        )
        assert len(payload["embeds"]) <= 10

    titles = [embed["title"] for payload in payloads for embed in payload["embeds"][1:]]
    assert titles == [f"🌐 long{i}[.]example" for i in range(8)]


def test_oversized_metadata_and_lists_are_truncated_explicitly():
    long_domain = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 63, "example"])
    alert = PendingAlert(
        "B" * 1000,
        "LIKELY",
        [
            record(
                long_domain,
                level="LIKELY",
                registrar="R" * 1000,
                reg_date="D" * 500,
                cert_not_before="2026-09-20T21:00:00+00:00",
                nameservers_list=[f"ns{i}.example.net" for i in range(100)],
                all_ips=[f"192.0.2.{i}" for i in range(100)],
                matched_ips=[f"198.51.100.{i}" for i in range(100)],
                sha256="f" * 5000,
                profile="P" * 1000,
                batch_id="B" * 1000,
            )
        ],
    )

    payloads = build_early_warning_discord_payloads(alert)

    assert len(payloads) == 1
    assert_valid_payload(payloads[0])
    header, domain = payloads[0]["embeds"]

    header_fields = fields_by_name(header)
    assert header_fields["Profile"].endswith("... (truncated)")
    assert header_fields["Batch"].endswith("... (truncated)")
    assert len(header_fields["Profile"]) == 128
    assert len(header_fields["Batch"]) == 128

    assert domain["title"].endswith("... (truncated)")
    assert len(domain["title"]) == 256
    assert domain["footer"]["text"].endswith("... (truncated)")
    assert len(domain["footer"]["text"]) == 256

    fields = fields_by_name(domain)
    assert fields["Registrar"].endswith("... (truncated)")
    assert len(fields["Registrar"]) <= 256
    assert fields["Registered"].endswith("... (truncated)")
    assert len(fields["Registered"]) <= 128
    for name in (
        "🧨 Known attacker IP match",
        "Nameservers",
        "Resolved IPs",
    ):
        assert "… and " in fields[name]
        assert "more\n```" in fields[name]
        assert len(fields[name]) <= 1024
    assert fields["Certificate SHA-256"].startswith("```\n")
    assert fields["Certificate SHA-256"].endswith("... (truncated)\n```")
    assert len(fields["Certificate SHA-256"]) <= 512


def test_empty_alert_and_unknown_level_fail_fast():
    with pytest.raises(ValueError, match="without records"):
        build_early_warning_discord_payloads(PendingAlert("batch-1", "POSSIBLE", []))

    with pytest.raises(ValueError, match="Unknown early-warning alert level"):
        build_early_warning_discord_payloads(
            PendingAlert("batch-1", "MAYBE", [record("example.com")])
        )
