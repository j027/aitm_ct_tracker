import asyncio
import os
import sys
import time
from contextlib import suppress
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ct_watcher import file_watcher
from ct_watcher.state import state


async def _wait_for(predicate):
    deadline = asyncio.get_running_loop().time() + 1
    while not predicate():
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError("Timed out waiting for file watcher update")
        await asyncio.sleep(0.01)


def _write_with_mtime(path, content, mtime):
    path.write_text(content)
    os.utime(path, (mtime, mtime))


def test_discord_email_template_is_reloaded_and_cleared_at_runtime(tmp_path, monkeypatch):
    template_path = tmp_path / "discord_email_template.txt"

    def load_test_template():
        if not template_path.exists():
            return None
        return template_path.read_text()

    watched = (
        (
            template_path,
            "discord_email_template",
            load_test_template,
            False,
        ),
    )
    monkeypatch.setattr(file_watcher, "_WATCHED", watched)
    monkeypatch.setattr(file_watcher, "DISCORD_EMAIL_TEMPLATE_FILE", template_path)
    monkeypatch.setattr(file_watcher, "CHECK_INTERVAL", 0.01)

    async def scenario():
        with patch.object(state, "discord_email_template", None):
            task = asyncio.create_task(file_watcher.start_file_watcher())
            try:
                await asyncio.sleep(0)

                _write_with_mtime(template_path, "First custom body", time.time() + 10)
                await _wait_for(lambda: state.discord_email_template == "First custom body")

                _write_with_mtime(template_path, "Updated custom body", time.time() + 20)
                await _wait_for(lambda: state.discord_email_template == "Updated custom body")

                template_path.unlink()
                await _wait_for(lambda: state.discord_email_template is None)

                _write_with_mtime(template_path, "Recreated body", time.time() + 30)
                await _wait_for(lambda: state.discord_email_template == "Recreated body")
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    asyncio.run(scenario())
