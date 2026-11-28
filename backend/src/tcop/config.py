"""Application settings.

Every deployment-specific value (credentials, API keys, schedules) comes from environment
variables prefixed with ``TCOP_``, so the same image runs unchanged on a dev machine and on the
TrueNAS host.
"""

from functools import lru_cache

from pydantic import Field, SecretStr, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class MissingSettingError(RuntimeError):
    def __init__(self, name: str) -> None:
        super().__init__(f"TCOP_{name.upper()} must be set for this command")


def _csv(value: str) -> list[str]:
    return [p.strip() for p in value.split(",") if p.strip()]


class Settings(BaseSettings):
    # Empty vars count as unset: the server compose file passes every setting as
    # ${VAR:-}, so a blank optional value must fall back to its default.
    model_config = SettingsConfigDict(
        env_prefix="TCOP_", env_file=".env", extra="ignore", env_ignore_empty=True
    )

    database_url: str = Field(description="SQLAlchemy URL, e.g. postgresql+psycopg://...")

    # --- Cloudflare (docs/cloudflare.md) ------------------------------------------------
    # API token with Zone Analytics read, Zone DNS read and Account Cloudflare Tunnel read
    # (plus Account Filter Lists edit for the optional block list sync).
    cf_api_token: SecretStr | None = None
    cf_account_id: str | None = None
    # Zones and tunnels to watch, comma separated. Blank: every one the token can see.
    cf_zone_ids: str = ""
    cf_tunnel_ids: str = ""
    # A Cloudflare custom IP list that malicious IPs are synced into (blank: no sync).
    cf_block_list_id: str | None = None
    # How often traffic is pulled from Cloudflare, in seconds.
    poll_seconds: int = Field(default=300, ge=60)

    # --- Retention ---
    retention_days: int = Field(default=30, ge=1, le=31)
    finding_retention_days: int = Field(default=365, ge=1)

    # --- Notifications ---
    # Apprise URLs, comma or space separated: mailto://user:app-password@gmail.com, ntfy://,
    # discord://... (github.com/caronc/apprise/wiki). Unset: no notifications.
    apprise_urls: SecretStr | None = None
    # This app's address as you open it, for links in notifications (http://nas:8020).
    public_url: str | None = None

    # Password for the web UI and API. Unset leaves both open to anyone on the LAN.
    admin_password: SecretStr | None = None
    session_days: float = Field(default=30.0, gt=0)

    api_host: str = "0.0.0.0"
    api_port: int = 8000
    # Addresses of reverse proxies whose X-Forwarded-For/-Proto headers to trust, comma
    # separated (IPs or CIDRs, or * for any).
    trusted_proxies: str | None = None
    web_dist_dir: str | None = None
    log_level: str = "INFO"
    # The commit the image was built from (set by the Dockerfile), shown in the UI so you can
    # tell which build Portainer is running.
    git_sha: str = "dev"

    # `tcop backup`: a database dump into backup_dir every backup_interval_hours, keeping
    # the newest backup_keep. The server stack mounts <TCOP_DATA_DIR>/backups there.
    backup_dir: str = "/backups"
    backup_interval_hours: float = Field(default=24.0, ge=1)
    backup_keep: int = Field(default=14, ge=1)
    # Where pg_dump and pg_restore are; the image installs PostgreSQL 16's.
    pg_bin_dir: str = "/usr/lib/postgresql/16/bin"

    watcher_heartbeat_file: str = "/tmp/tcop-watcher-heartbeat"
    watcher_tick_seconds: float = Field(default=10.0, gt=0)

    @field_validator(
        "cf_account_id", "cf_zone_ids", "cf_tunnel_ids", "cf_block_list_id", mode="before"
    )
    @classmethod
    def _drop_comments(cls, value, info: ValidationInfo):
        """Docker's env_file reads `NAME= # note` as the value "# note"; treat it as blank."""
        if isinstance(value, str) and value.strip().startswith("#"):
            return "" if info.field_name in ("cf_zone_ids", "cf_tunnel_ids") else None
        return value

    @property
    def cf_zone_id_list(self) -> list[str]:
        return _csv(self.cf_zone_ids)

    @property
    def cf_tunnel_id_list(self) -> list[str]:
        return _csv(self.cf_tunnel_ids)

    def require(self, name: str):
        value = getattr(self, name)
        if value is None:
            raise MissingSettingError(name)
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
