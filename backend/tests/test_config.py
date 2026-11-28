import pytest

from tcop.config import MissingSettingError, get_settings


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
