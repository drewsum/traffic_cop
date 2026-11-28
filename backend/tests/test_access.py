"""Cloudflare Access protection per hostname, and spotting admin UIs (no network)."""

import pytest
from cf_helpers import fixture

from tcop.exposure.access import (
    BYPASS,
    EVERYONE,
    LOGIN,
    PARTIAL,
    PUBLIC,
    AccessApp,
    admin_ui,
    classify,
    parse_apps,
    protection,
)

EVERYONE_RULE = {"everyone": {}}
EMAIL_RULE = {"email": {"email": "someone@example.com"}}


@pytest.mark.parametrize(
    ("policies", "expected"),
    [
        ([], LOGIN),  # no policy: Access lets nobody in
        ([{"decision": "allow", "include": [EMAIL_RULE]}], LOGIN),
        ([{"decision": "allow", "include": [EVERYONE_RULE]}], EVERYONE),
        # Everyone, but required to be on a network or in a group: not just anyone.
        ([{"decision": "allow", "include": [EVERYONE_RULE], "require": [{"ip": {}}]}], LOGIN),
        ([{"decision": "bypass", "include": [EVERYONE_RULE]},
          {"decision": "allow", "include": [EMAIL_RULE]}], BYPASS),
        ([{"decision": "non_identity", "include": [EVERYONE_RULE]}], BYPASS),
        # Bypass for an office network only: everyone else still logs in.
        ([{"decision": "bypass", "include": [{"ip": {"ip": "198.51.100.0/24"}}]}], LOGIN),
    ],
)  # fmt: skip
def test_protection(policies, expected):
    assert protection(policies) == expected


def test_parse_apps_reads_destinations_and_older_fields():
    apps = parse_apps(fixture("access_apps.json")["result"])
    assert apps == [
        AccessApp("Photos", (("photos.example.com", ""),), LOGIN),
        AccessApp("Media admin", (("family-media.example.com", "/admin"),), LOGIN),
    ]
    old = parse_apps(
        [{"name": "Old", "domain": "x.example.com", "self_hosted_domains": ["a.example.com/b/*"],
          "policies": []},
         {"name": "Launcher", "type": "app_launcher", "domain": ""}]
    )  # fmt: skip
    assert old == [AccessApp("Old", (("a.example.com", "/b"),), LOGIN)]


def test_classify():
    apps = [
        AccessApp("Wild", (("*.example.com", ""),), EVERYONE),
        AccessApp("Vault", (("vault.example.com", ""),), LOGIN),
        AccessApp("Admin path", (("media.example.com", "/admin"),), LOGIN),
    ]
    assert classify("vault.example.com", "", apps) == (LOGIN, "Vault")  # exact beats wildcard
    assert classify("git.example.com", "", apps) == (EVERYONE, "Wild")
    assert classify("example.net", "", apps) == (PUBLIC, None)
    narrow = apps[2:]
    assert classify("media.example.com", "", narrow) == (PARTIAL, "Admin path")
    assert classify("media.example.com", "/admin", narrow) == (LOGIN, "Admin path")
    assert classify("media.example.com", "/admin/users", narrow) == (LOGIN, "Admin path")
    assert classify("media.example.com", "/administrator", narrow) == (PARTIAL, "Admin path")


@pytest.mark.parametrize(
    ("hostname", "service", "name", "image", "expected"),
    [
        (
            "docker.example.com",
            "http://192.0.2.10:9443",
            "portainer",
            "portainer/portainer-ce:2.33",
            "Portainer",
        ),
        (
            "tv.example.com",
            "http://192.0.2.10:8989",
            "media-sonarr-1",
            "lscr.io/linuxserver/sonarr:4",
            "Sonarr",
        ),
        ("grafana.example.com", "http://grafana:3000", None, None, "Grafana"),
        ("admin.example.com", "http://192.0.2.10:8080", None, None, "an admin page"),
        ("x.example.com", "http://192.0.2.10:9443", None, None, "Portainer"),
        ("nas.example.com", "https://192.0.2.10:443", None, None, "the NAS's web UI"),
        (
            "photos.example.com",
            "http://192.0.2.10:2283",
            "immich",
            "ghcr.io/immich-app/immich-server:v2",
            None,
        ),
        ("blog.example.com", "http://192.0.2.10:443", "blog", "nginx:1.29", None),
        ("adminer.example.com", "http://192.0.2.10:80", "docs", "nginx", None),
        ("myadminer.example.com", "http://192.0.2.10:8080", None, None, None),
    ],
)
def test_admin_ui(hostname, service, name, image, expected):
    """A known container decides by its image and name (an nginx container is not Adminer,
    whatever its hostname); without one, whole hostname labels and well-known ports do."""
    assert admin_ui(hostname, service, name, image, "192.0.2.10") == expected
