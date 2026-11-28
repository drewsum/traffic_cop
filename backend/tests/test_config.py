from pathlib import Path

import pytest

from tcop.config import MissingSettingError, Settings, get_settings


def test_blank_values_fall_back_to_defaults(monkeypatch):
    monkeypatch.setenv("TCOP_POLL_SECONDS", "")
    monkeypatch.setenv("TCOP_CF_TUNNEL_IDS", "")
    s = get_settings()
    assert s.poll_seconds == 300
    assert s.cf_tunnel_id_list == []


def test_id_lists_are_split_and_trimmed(monkeypatch):
    monkeypatch.setenv("TCOP_CF_ZONE_IDS", " abc , def,,")
    assert get_settings().cf_zone_id_list == ["abc", "def"]


def test_comment_only_values_count_as_blank(monkeypatch):
    # What Docker's env_file makes of `TCOP_CF_ZONE_IDS= # comma separated`.
    monkeypatch.setenv("TCOP_CF_ZONE_IDS", "# comma separated")
    monkeypatch.setenv("TCOP_CF_BLOCK_LIST_ID", "# optional")
    monkeypatch.setenv("TCOP_NAS_HOST", "# the NAS's LAN address")
    s = get_settings()
    assert s.cf_zone_id_list == [] and s.cf_block_list_id is None and s.nas_host is None


def test_retention_cannot_exceed_what_cloudflare_keeps(monkeypatch):
    monkeypatch.setenv("TCOP_RETENTION_DAYS", "45")
    with pytest.raises(ValueError):
        get_settings()


def test_require_names_the_env_var():
    with pytest.raises(MissingSettingError, match="TCOP_CF_API_TOKEN"):
        get_settings().require("cf_api_token")


def test_secrets_never_show_in_repr(monkeypatch):
    monkeypatch.setenv("TCOP_CF_API_TOKEN", "super-secret-token")
    assert "super-secret-token" not in repr(get_settings())


# Set inside the image or by compose itself, never by the user.
INTERNAL = {"api_host", "api_port", "web_dist_dir", "git_sha", "backup_dir", "pg_bin_dir",
            "geoip_dir", "watcher_heartbeat_file", "watcher_tick_seconds"}  # fmt: skip


# Read only by `tcop sensor`, which has its own environment in the stack.
SENSOR_ONLY = {"sensor_api_url", "sensor_subnets", "sensor_outbound"}


def _sensor_service(compose: str) -> str:
    start = compose.index("\n  sensor:\n")
    return compose[start : compose.index("\n\n", start + 1)]


def test_the_sensor_service_is_off_by_default_and_gets_no_app_secrets():
    root = Path(__file__).resolve().parents[2]
    sensor = _sensor_service((root / "deploy" / "portainer-compose.yml").read_text())
    assert "replicas: ${TCOP_SENSOR_ENABLED:-0}" in sensor
    assert "      TCOP_SENSOR_TOKEN: " in sensor
    assert "tcop-env" not in sensor and "DATABASE_URL" not in sensor


def test_every_setting_reaches_the_server_stack_and_the_example():
    """Portainer passes only what x-tcop-env names, so a setting missing there is silently
    ignored on the server."""
    root = Path(__file__).resolve().parents[2]
    compose = (root / "deploy" / "portainer-compose.yml").read_text()
    example = (root / ".env.example").read_text()
    sensor = _sensor_service(compose)
    for name in set(Settings.model_fields) - INTERNAL:
        var = f"TCOP_{name.upper()}"
        if name in SENSOR_ONLY:
            assert f"      {var}: " in sensor, f"{var} is missing from the sensor service"
        else:
            assert f"  {var}: " in compose, f"{var} is missing from x-tcop-env"
        if name != "database_url":  # compose builds it from the POSTGRES_* values
            assert f"\n{var}=" in example, f"{var} is missing from .env.example"
