import os
import sys
from unittest.mock import patch
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher.discord import generate_mailto_link
from ct_watcher.state import state

TARGET = {"name": "Test University", "email": "security@test.edu"}


def _make_link():
    url, _ = generate_mailto_link(
        target_info=TARGET,
        domain="evil.example.com",
        all_domains=["evil.example.com"],
    )
    return url


def _mailto_body(url):
    return unquote(url.split("&body=", 1)[1])


class TestDiscordMailtoTemplate:
    def test_uses_discord_template_when_present(self):
        with (
            patch.object(state, "email_template", "Standard body\n{IOCS_LIST}"),
            patch.object(state, "discord_email_template", "Discord body\n{IOCS_LIST}"),
        ):
            body = _mailto_body(_make_link())

        assert "Discord body" in body
        assert "Standard body" not in body
        assert "evil[.]example[.]com" in body

    def test_falls_back_to_standard_template(self):
        with (
            patch.object(state, "email_template", "Standard body\n{IOCS_LIST}"),
            patch.object(state, "discord_email_template", None),
        ):
            body = _mailto_body(_make_link())

        assert "Standard body" in body
        assert "evil[.]example[.]com" in body

    def test_fallback_tracks_standard_template_changes(self):
        with patch.object(state, "discord_email_template", None):
            with patch.object(state, "email_template", "First standard body\n{IOCS_LIST}"):
                first_body = _mailto_body(_make_link())
            with patch.object(state, "email_template", "Updated standard body\n{IOCS_LIST}"):
                updated_body = _mailto_body(_make_link())

        assert "First standard body" in first_body
        assert "Updated standard body" in updated_body

    def test_strips_identifier_from_discord_template(self):
        with (
            patch.object(state, "email_template", "Standard body\n{IOCS_LIST}"),
            patch.object(
                state,
                "discord_email_template",
                "Discord body\n\n{IDENTIFIER}\n\nIOCs:\n{IOCS_LIST}",
            ),
        ):
            body = _mailto_body(_make_link())

        assert "Discord body" in body
        assert "{IDENTIFIER}" not in body

    def test_empty_discord_template_does_not_fall_back(self):
        with (
            patch.object(state, "email_template", "Standard body\n{IOCS_LIST}"),
            patch.object(state, "discord_email_template", ""),
        ):
            body = _mailto_body(_make_link())

        assert "Standard body" not in body
        assert body == "evil[.]example[.]com"
