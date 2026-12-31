import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_config(code, env_overrides, cwd):
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT
    env["CERTSTREAM_WS_URL"] = "ws://127.0.0.1:8080/"
    env.pop("CT_CONFIG_DIR", None)
    env.pop("CT_DATA_DIR", None)
    for key, value in env_overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def _import_config(env_overrides, cwd=PROJECT_ROOT):
    return _run_config("import ct_watcher.config", env_overrides, cwd)


def _config_paths(env_overrides, cwd):
    code = """
import json
import ct_watcher.config as c
print(json.dumps({
    "CONFIG_DIR": str(c.CONFIG_DIR),
    "DATA_DIR": str(c.DATA_DIR),
    "TARGETS_FILE": str(c.TARGETS_FILE),
    "EMAIL_TEMPLATE_FILE": str(c.EMAIL_TEMPLATE_FILE),
    "DISCORD_EMAIL_TEMPLATE_FILE": str(c.DISCORD_EMAIL_TEMPLATE_FILE),
    "KNOWN_IPS_FILE": str(c.KNOWN_IPS_FILE),
    "WATCHED_ORG_IDS_FILE": str(c.WATCHED_ORG_IDS_FILE),
    "KNOWN_DOMAINS_FILE": str(c.KNOWN_DOMAINS_FILE),
    "EXPIRED_DOMAINS_FILE": str(c.EXPIRED_DOMAINS_FILE),
    "EARLY_WARNING_PROFILES_FILE": str(c.EARLY_WARNING_PROFILES_FILE),
    "NOISE_WORDS_FILE": str(c.NOISE_WORDS_FILE),
    "ATTACKER_IPS_FILE": str(c.ATTACKER_IPS_FILE),
    "ALERTS_CSV_FILE": str(c.ALERTS_CSV_FILE),
    "EARLY_WARNINGS_CSV_FILE": str(c.EARLY_WARNINGS_CSV_FILE),
    "CDN_CACHE_FILE": str(c.CDN_CACHE_FILE),
}))
"""
    result = _run_config(code, env_overrides, cwd)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def _no_channels():
    return {
        "DISCORD_WEBHOOK": "",
        "APPRISE_URLS": "",
        "EMAIL_ENABLED": "false",
        "SMTP_ENABLED": "false",
    }


class TestConfigImport:
    def test_no_notification_channel_is_allowed(self):
        result = _import_config(_no_channels())
        assert result.returncode == 0, result.stderr

    def test_email_only_is_allowed(self):
        overrides = _no_channels()
        overrides["EMAIL_ENABLED"] = "true"
        overrides["SMTP_ENABLED"] = "true"
        result = _import_config(overrides)
        assert result.returncode == 0, result.stderr

    def test_missing_certstream_ws_url_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = _import_config({"CERTSTREAM_WS_URL": None}, cwd=tmpdir)
        assert result.returncode != 0
        assert "CERTSTREAM_WS_URL" in result.stderr


class TestPathOverrides:
    def test_defaults_are_working_directory(self, tmp_path):
        paths = _config_paths({}, tmp_path)

        assert paths["CONFIG_DIR"] == "."
        assert paths["DATA_DIR"] == "."
        assert paths["TARGETS_FILE"] == "targets.json"
        assert paths["EMAIL_TEMPLATE_FILE"] == "email_template.txt"
        assert paths["DISCORD_EMAIL_TEMPLATE_FILE"] == "discord_email_template.txt"
        assert paths["KNOWN_IPS_FILE"] == "known_ips.txt"
        assert paths["WATCHED_ORG_IDS_FILE"] == "watched_org_ids.txt"
        assert paths["KNOWN_DOMAINS_FILE"] == "known_domains.txt"
        assert paths["EXPIRED_DOMAINS_FILE"] == "expired_domains.txt"
        assert paths["EARLY_WARNING_PROFILES_FILE"] == "early_warning_profiles.json"
        assert paths["ATTACKER_IPS_FILE"] == "attacker_ips.json"
        assert paths["ALERTS_CSV_FILE"] == "alerts.csv"
        assert paths["EARLY_WARNINGS_CSV_FILE"] == "early_warnings.csv"
        assert paths["CDN_CACHE_FILE"] == "cdn_ranges_cache.json"
        assert paths["NOISE_WORDS_FILE"] == str(Path(PROJECT_ROOT).resolve() / "noise_words.txt")

    def test_config_dir_only_moves_config_files(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()

        paths = _config_paths({"CT_CONFIG_DIR": str(config_dir)}, tmp_path)

        assert paths["CONFIG_DIR"] == str(config_dir)
        assert paths["DATA_DIR"] == "."
        assert paths["TARGETS_FILE"] == str(config_dir / "targets.json")
        assert paths["EMAIL_TEMPLATE_FILE"] == str(config_dir / "email_template.txt")
        assert paths["DISCORD_EMAIL_TEMPLATE_FILE"] == str(
            config_dir / "discord_email_template.txt"
        )
        assert paths["KNOWN_IPS_FILE"] == str(config_dir / "known_ips.txt")
        assert paths["WATCHED_ORG_IDS_FILE"] == str(config_dir / "watched_org_ids.txt")
        assert paths["KNOWN_DOMAINS_FILE"] == str(config_dir / "known_domains.txt")
        assert paths["EXPIRED_DOMAINS_FILE"] == str(config_dir / "expired_domains.txt")
        assert paths["EARLY_WARNING_PROFILES_FILE"] == str(
            config_dir / "early_warning_profiles.json"
        )
        assert paths["ATTACKER_IPS_FILE"] == "attacker_ips.json"
        assert paths["ALERTS_CSV_FILE"] == "alerts.csv"
        assert paths["EARLY_WARNINGS_CSV_FILE"] == "early_warnings.csv"
        assert paths["CDN_CACHE_FILE"] == "cdn_ranges_cache.json"

    def test_data_dir_only_moves_data_files(self, tmp_path):
        data_dir = tmp_path / "data"

        paths = _config_paths({"CT_DATA_DIR": str(data_dir)}, tmp_path)

        assert paths["CONFIG_DIR"] == "."
        assert paths["DATA_DIR"] == str(data_dir)
        assert paths["TARGETS_FILE"] == "targets.json"
        assert paths["KNOWN_DOMAINS_FILE"] == "known_domains.txt"
        assert paths["ATTACKER_IPS_FILE"] == str(data_dir / "attacker_ips.json")
        assert paths["ALERTS_CSV_FILE"] == str(data_dir / "alerts.csv")
        assert paths["CDN_CACHE_FILE"] == str(data_dir / "cdn_ranges_cache.json")

    def test_config_and_data_dirs_are_independent(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        data_dir = tmp_path / "data"

        paths = _config_paths(
            {"CT_CONFIG_DIR": str(config_dir), "CT_DATA_DIR": str(data_dir)},
            tmp_path,
        )

        assert paths["TARGETS_FILE"] == str(config_dir / "targets.json")
        assert paths["KNOWN_DOMAINS_FILE"] == str(config_dir / "known_domains.txt")
        assert paths["ALERTS_CSV_FILE"] == str(data_dir / "alerts.csv")
        assert paths["ATTACKER_IPS_FILE"] == str(data_dir / "attacker_ips.json")
        assert paths["CDN_CACHE_FILE"] == str(data_dir / "cdn_ranges_cache.json")

    def test_noise_words_stays_in_repo(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()

        paths = _config_paths({"CT_CONFIG_DIR": str(config_dir)}, tmp_path)

        assert paths["NOISE_WORDS_FILE"] == str(Path(PROJECT_ROOT).resolve() / "noise_words.txt")


class TestEnvFileLoading:
    def test_config_dir_env_is_loaded_when_set_in_process_env(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        data_dir = tmp_path / "data"
        (config_dir / ".env").write_text(f"CT_DATA_DIR={data_dir}\n")
        work_dir = tmp_path / "work"
        work_dir.mkdir()

        paths = _config_paths({"CT_CONFIG_DIR": str(config_dir)}, work_dir)

        assert paths["DATA_DIR"] == str(data_dir)

    def test_config_dir_env_is_not_loaded_when_config_dir_comes_from_local_env(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        data_dir = tmp_path / "data"
        (config_dir / ".env").write_text(f"CT_DATA_DIR={data_dir}\n")
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        (work_dir / ".env").write_text(f"CT_CONFIG_DIR={config_dir}\n")

        paths = _config_paths({}, work_dir)

        assert paths["CONFIG_DIR"] == str(config_dir)
        assert paths["DATA_DIR"] == "."


class TestEnsureDirs:
    def test_creates_data_dir(self, tmp_path):
        config_dir = tmp_path / "config"
        config_dir.mkdir()
        data_dir = tmp_path / "data"
        code = "from ct_watcher.config import ensure_dirs; ensure_dirs()"

        result = _run_config(
            code,
            {"CT_CONFIG_DIR": str(config_dir), "CT_DATA_DIR": str(data_dir)},
            tmp_path,
        )

        assert result.returncode == 0, result.stderr
        assert data_dir.is_dir()

    def test_rejects_missing_config_dir(self, tmp_path):
        missing = tmp_path / "missing"
        code = "from ct_watcher.config import ensure_dirs; ensure_dirs()"

        result = _run_config(code, {"CT_CONFIG_DIR": str(missing)}, tmp_path)

        assert result.returncode != 0
        assert "CT_CONFIG_DIR" in result.stderr
