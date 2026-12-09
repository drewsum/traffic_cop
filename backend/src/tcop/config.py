"""Application settings.

Every deployment-specific value (credentials, API keys, schedules) comes from environment
variables prefixed with ``TCOP_``, so the same image runs unchanged on a dev machine and on the
TrueNAS host.
"""

from functools import lru_cache
from typing import Literal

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

    # SQLAlchemy URL, e.g. postgresql+psycopg://... Every role needs it but the sensor.
    database_url: str = ""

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

    # --- Exposure (docs/exposure.md) ----------------------------------------------------
    # The docker-socket-proxy sidecar (read-only, containers only), for mapping each tunnel
    # hostname to its container. Unset: no container mapping.
    docker_url: str | None = None
    # The NAS's own LAN address: ingress services pointing at it are matched to published
    # container ports, and it's the target of the daily LAN port scan. Unset: no scan.
    nas_host: str | None = None
    # Ports for the LAN scan, comma separated, ranges allowed ("22,80,8000-8100"). Blank: a
    # built-in list of common service ports. Published container ports are always added.
    lan_scan_ports: str = ""
    # Ask Shodan InternetDB which ports the internet sees open on the WAN IP, every 6 hours.
    wan_check: bool = True
    # cloudflared's Prometheus metrics, for each connector's connections, requests, errors and
    # latency: comma separated URLs, each optionally named ("media=http://nas:2000/metrics").
    # Blank: every running cloudflared container that publishes a port, on nas_host.
    cloudflared_metrics: str = ""

    # --- LAN traffic sensor (docs/lan-traffic.md) --------------------------------------
    # Shared by the sensor and the API: the sensor reports its flows with it. Unset: no
    # sensor (its reports are refused, and its health check is off).
    sensor_token: SecretStr | None = None
    # Sensor only: where it reaches the API from the host's network.
    sensor_api_url: str = "http://127.0.0.1:8020"
    # Sensor only: client networks that count as the LAN, comma separated CIDRs.
    sensor_subnets: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10"
    # Sensor only: also record the NAS's connections out to the internet, which detection
    # checks against the threat feeds.
    sensor_outbound: bool = True
    # Distinct NAS ports one LAN client touches within 10 minutes that count as a port
    # scan, and connections to a login port (SSH, SMB, ...) that count as brute force.
    lan_port_scan_threshold: int = Field(default=15, ge=2)
    lan_brute_force_threshold: int = Field(default=30, ge=2)

    # --- Threat intel (docs/intel.md) --------------------------------------------------
    # Built-in feeds to use, comma separated (firehol_level1, spamhaus_drop, blocklist_de,
    # cins_army, et_compromised, tor_exits). Blank: all of them; "none": none.
    intel_feeds: str = ""
    # More feeds, as name=url pairs, comma separated: plain lists of IPs or CIDRs.
    intel_extra_feeds: str = ""
    # AbuseIPDB (free account): looks up IPs that already look bad. Unset: no lookups.
    abuseipdb_api_key: SecretStr | None = None
    abuseipdb_daily_limit: int = Field(default=1000, ge=0)
    # GeoIP for each visitor's network (ASN): DB-IP Lite, or MaxMind GeoLite2 with a free
    # license key. Downloaded into geoip_dir and kept current.
    maxmind_license_key: SecretStr | None = None
    geoip_dir: str = "/geoip"
    geoip_refresh_days: float = Field(default=7.0, gt=0)

    # --- Detection (docs/detection.md) ------------------------------------------------
    # Rules score each IP over the last 24 hours; the total sets the verdict.
    suspicious_score: int = Field(default=40, ge=1)
    malicious_score: int = Field(default=100, ge=1)
    # Per-rule multipliers, rule=weight, comma separated ("geo=0.5,cf_blocked=0"); 0 turns
    # a rule off. Rules: feed_hit, scanner_ua, exploit_path, brute_force, enumeration, geo,
    # volume_spike, unknown_host, cf_blocked; on the LAN, lan_new_device, lan_port_scan,
    # lan_brute_force, lan_spike and outbound_bad_ip.
    rule_weights: str = ""
    # Countries your own visitors come from, ISO codes, comma separated ("US,CA"): visits
    # from anywhere else score a little. Blank: no home countries.
    home_countries: str = ""
    # More probe paths for the exploit_path rule: regular expressions, comma separated, each
    # with optional points ("/secret-admin=50"; default 30).
    extra_probe_paths: str = ""
    # 401/403 responses on one hostname from one IP within 10 minutes that count as brute
    # force, and distinct 404 paths from one IP within 10 minutes that count as enumeration.
    brute_force_threshold: int = Field(default=10, ge=2)
    enumeration_threshold: int = Field(default=20, ge=2)
    # How many times its usual traffic for that hour a hostname must get to be a spike.
    spike_factor: float = Field(default=5.0, gt=1)
    # IPs and networks never scored, comma separated (the NAS's own WAN IP always is).
    allow_ips: str = ""

    # --- Blocklist (docs/blocklist.md) --------------------------------------------------
    # Malicious IPs stay blocklisted this many days after they were last seen.
    block_ttl_days: float = Field(default=30.0, gt=0)
    # Suspicious IPs whose AbuseIPDB confidence is at least this are blocklisted too, like
    # malicious ones. 0: block malicious IPs only.
    block_min_abuse_score: int = Field(default=80, ge=0, le=100)
    # Token for GET /feed/blocklist.txt?token=... (separate from the UI password). Unset:
    # no feed. Use a long random one: openssl rand -hex 24.
    feed_token: SecretStr | None = None
    # Most entries to put in the Cloudflare list (the free plan allows 10,000 list items).
    cf_block_list_max: int = Field(default=10000, ge=1)

    # --- Retention ---
    retention_days: int = Field(default=30, ge=1, le=31)
    finding_retention_days: int = Field(default=365, ge=1)

    # --- Notifications ---
    # Apprise URLs, comma or space separated: mailto://user:app-password@gmail.com, ntfy://,
    # discord://... (github.com/caronc/apprise/wiki). Unset: no notifications.
    apprise_urls: SecretStr | None = None
    # This app's address as you open it, for links in notifications (http://nas:8020).
    public_url: str | None = None
    # Alert on findings at this verdict or worse.
    notify_min_verdict: Literal["suspicious", "malicious"] = "suspicious"
    # Alert on exposure changes at this severity or worse; off for none.
    notify_exposure: Literal["info", "warning", "critical", "off"] = "info"
    # The most messages in any hour; the rest wait and go out together.
    notify_max_per_hour: int = Field(default=10, ge=1)
    # A daily summary at digest_hour local time (the TZ variable).
    notify_digest: bool = False
    digest_hour: int = Field(default=8, ge=0, le=23)

    # Token for GET /metrics (Prometheus; docs/metrics.md). Unset: no /metrics.
    metrics_token: SecretStr | None = None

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
        "cf_account_id",
        "cf_zone_ids",
        "cf_tunnel_ids",
        "cf_block_list_id",
        "docker_url",
        "nas_host",
        "lan_scan_ports",
        "intel_feeds",
        "intel_extra_feeds",
        "abuseipdb_api_key",
        "maxmind_license_key",
        "rule_weights",
        "home_countries",
        "extra_probe_paths",
        "allow_ips",
        "feed_token",
        "metrics_token",
        "cloudflared_metrics",
        "sensor_token",
        "sensor_subnets",
        mode="before",
    )
    @classmethod
    def _drop_comments(cls, value, info: ValidationInfo):
        """Docker's env_file reads `NAME= # note` as the value "# note"; treat it as blank."""
        if isinstance(value, str) and value.strip().startswith("#"):
            blank = (
                "cf_zone_ids",
                "cf_tunnel_ids",
                "lan_scan_ports",
                "intel_feeds",
                "intel_extra_feeds",
                "rule_weights",
                "home_countries",
                "extra_probe_paths",
                "allow_ips",
                "cloudflared_metrics",
            )
            if info.field_name == "sensor_subnets":
                return cls.model_fields["sensor_subnets"].default
            return "" if info.field_name in blank else None
        return value

    @property
    def cf_zone_id_list(self) -> list[str]:
        return _csv(self.cf_zone_ids)

    @property
    def cf_tunnel_id_list(self) -> list[str]:
        return _csv(self.cf_tunnel_ids)

    def require_database_url(self) -> str:
        if not self.database_url:
            raise MissingSettingError("database_url")
        return self.database_url

    def require(self, name: str):
        value = getattr(self, name)
        if value is None:
            raise MissingSettingError(name)
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
