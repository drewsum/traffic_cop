"""Bring the exposure tables up to date with what was just seen, recording each change as an
exposure event.

Every store function works in the caller's transaction. ``baseline`` is true on an
inventory's first run: everything is new then, so "added" and "opened" events are skipped
(problems such as stale DNS are still recorded).
"""

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from tcop.db.models import ExposureEvent, Hostname, LanPort, Tunnel, WanPort
from tcop.exposure import access as acc
from tcop.exposure.cloudflare import UP, IngressRule, TunnelInfo, TunnelRecord, host_matches
from tcop.exposure.docker import Container, is_nas, match_service, parse_service
from tcop.exposure.wan import WanReport


def add_event(
    session: Session,
    now: datetime,
    kind: str,
    severity: str,
    subject: str,
    message: str,
    **details,
) -> None:
    session.add(
        ExposureEvent(
            at=now,
            kind=kind,
            severity=severity,
            subject=subject,
            message=message,
            details=details or None,
        )
    )


# --- tunnels ---------------------------------------------------------------------------


def store_tunnels(
    session: Session, tunnels: list[TunnelInfo], now: datetime, baseline: bool
) -> None:
    rows = {t.id: t for t in session.scalars(select(Tunnel))}
    for t in tunnels:
        row = rows.pop(t.id, None)
        if row is None or not row.active:
            if not baseline:
                add_event(
                    session, now, "tunnel_added", "info", t.name, f"Tunnel {t.name} was added."
                )
            if row is None:
                row = Tunnel(id=t.id, first_seen=now)
                session.add(row)
            was_up = None
        else:
            was_up = row.status in UP
        is_up = t.status in UP
        if was_up is True and not is_up:
            add_event(
                session,
                now,
                "tunnel_down",
                "warning",
                t.name,
                f"Tunnel {t.name} is {t.status}: its hostnames are unreachable.",
                status=t.status,
            )
        elif was_up is False and is_up:
            add_event(session, now, "tunnel_up", "info", t.name, f"Tunnel {t.name} is back up.")
        row.name, row.status, row.connections = t.name, t.status, t.connections
        row.config_src, row.last_seen, row.active = t.config_src, now, True
    for row in rows.values():
        if row.active:
            row.active, row.status = False, "deleted"
            add_event(
                session, now, "tunnel_removed", "info", row.name, f"Tunnel {row.name} was deleted."
            )


# --- hostnames -------------------------------------------------------------------------


def _dns_tunnel(records: list[TunnelRecord], hostname: str) -> str | None:
    """The tunnel a hostname's DNS points at (an exact record wins over a wildcard)."""
    exact = [r for r in records if r.hostname == hostname]
    near = exact or [
        r
        for r in records
        if host_matches(r.hostname, hostname) or host_matches(hostname, r.hostname)
    ]
    return near[0].tunnel_id if near else None


def store_hostnames(
    session: Session,
    rules: list[IngressRule],
    records: list[TunnelRecord] | None,
    containers: list[Container] | None,
    nas_host: str | None,
    now: datetime,
    baseline: bool,
    tunnel_names: dict[str, str],
    local_tunnels: Iterable[str] = (),
) -> None:
    """``records`` None: DNS couldn't be read, so DNS flags stay as they were. ``containers``
    None: Docker couldn't be read, so container fields stay as they were."""
    rows = {(r.hostname, r.path): r for r in session.scalars(select(Hostname))}
    seen: set[tuple[str, str]] = set()

    for rule in rules:
        key = (rule.hostname, rule.path)
        seen.add(key)
        label = rule.hostname + rule.path
        row = rows.get(key)
        new = row is None
        if row is None:
            row = Hostname(
                hostname=rule.hostname, path=rule.path, in_ingress=False, in_dns=False,
                first_seen=now,
            )  # fmt: skip
            session.add(row)
        tunnel = tunnel_names.get(rule.tunnel_id, rule.tunnel_id)
        if not row.in_ingress:
            if not baseline:
                add_event(
                    session,
                    now,
                    "hostname_added",
                    "warning",
                    label,
                    f"{label} is now exposed through tunnel {tunnel} to {rule.service}.",
                    service=rule.service,
                    tunnel=tunnel,
                )
        elif row.service != rule.service:
            add_event(
                session,
                now,
                "service_changed",
                "warning",
                label,
                f"{label} now goes to {rule.service} (was {row.service}).",
                service=rule.service,
                previous=row.service,
            )
        row.tunnel_id, row.service, row.in_ingress = rule.tunnel_id, rule.service, True
        row.active, row.last_seen = True, now
        if records is not None:
            dns_tunnel = _dns_tunnel(records, rule.hostname)
            if dns_tunnel is None and (new or row.in_dns):
                add_event(
                    session,
                    now,
                    "dns_missing",
                    "info",
                    label,
                    f"{label} has an ingress rule but no DNS record, so it can't be reached.",
                )
            row.in_dns, row.dns_tunnel_id = dns_tunnel is not None, dns_tunnel
        if containers is not None:
            match = match_service(rule.service, containers, nas_host)
            c = match.container if match else None
            row.container_name = c.name if c else None
            row.container_image = c.image if c else None
            row.container_status = c.status if c else None

    if records is not None:
        local = set(local_tunnels)
        for rec in records:
            # A locally managed tunnel's rules can't be read, so its DNS can't be judged.
            if rec.tunnel_id in local or any(host_matches(r.hostname, rec.hostname) for r in rules):
                continue
            key = (rec.hostname, "")
            if key in seen:
                continue
            seen.add(key)
            row = rows.get(key)
            if row is None:
                row = Hostname(
                    hostname=rec.hostname, path="", in_ingress=False, in_dns=False,
                    first_seen=now, active=False,
                )  # fmt: skip
                session.add(row)
            was_stale = row.active and row.in_dns and not row.in_ingress
            if row.in_ingress and row.active:
                add_event(
                    session,
                    now,
                    "hostname_removed",
                    "info",
                    rec.hostname,
                    f"{rec.hostname} lost its ingress rule.",
                )
            row.in_ingress, row.service, row.tunnel_id = False, None, None
            row.in_dns, row.dns_tunnel_id = True, rec.tunnel_id
            row.container_name = row.container_image = row.container_status = None
            row.active, row.last_seen = True, now
            if not was_stale:
                target = tunnel_names.get(rec.tunnel_id, f"a deleted tunnel ({rec.tunnel_id})")
                add_event(
                    session,
                    now,
                    "dns_stale",
                    "warning",
                    rec.hostname,
                    f"{rec.hostname} has a DNS record pointing at {target} but no ingress rule. "
                    "Delete the record if the service is gone.",
                    tunnel_id=rec.tunnel_id,
                )

    for key, row in rows.items():
        if key in seen or not row.active:
            continue
        if records is None and row.in_dns and not row.in_ingress:
            continue  # a DNS-only row, and DNS couldn't be read this time
        if row.in_ingress:
            label = row.hostname + row.path
            add_event(
                session, now, "hostname_removed", "info", label, f"{label} is no longer exposed."
            )
        row.in_ingress = row.active = False
        if records is not None:
            row.in_dns = False


# --- Cloudflare Access -----------------------------------------------------------------


def _flag(admin: str | None, protection: str | None) -> bool:
    """An admin UI that someone without your login can reach."""
    return bool(admin) and protection is not None and protection != acc.LOGIN


def store_access(
    session: Session, apps: list[acc.AccessApp] | None, nas_host: str | None, now: datetime
) -> list[Hostname]:
    """Each exposed hostname's Access protection and whether it serves an admin UI. ``apps``
    None: Access couldn't be read, so protection stays as it was. Returns the hostnames
    that serve an admin UI without Access asking for your login."""
    flagged = []
    rows = session.scalars(select(Hostname).where(Hostname.active, Hostname.in_ingress))
    for row in rows:
        label = row.hostname + row.path
        before = row.access
        was_flagged = _flag(row.admin_ui, before)
        row.admin_ui = acc.admin_ui(
            row.hostname, row.service, row.container_name, row.container_image, nas_host
        )
        if apps is not None:
            row.access, row.access_app = acc.classify(row.hostname, row.path, apps)
        if _flag(row.admin_ui, row.access):
            flagged.append(row)
            if not was_flagged:
                if row.access == acc.EVERYONE:
                    why = (
                        f"Access application {row.access_app} lets in anyone who can log in "
                        "(with one-time PINs, any email address)"
                    )
                else:
                    why = (
                        "no Cloudflare Access login is in front of it, so anyone on the "
                        "internet reaches its login page"
                    )
                add_event(
                    session, now, "admin_exposed", "warning", label,
                    f"{label} serves {row.admin_ui}, and {why}.",
                    admin_ui=row.admin_ui, access=row.access,
                )  # fmt: skip
                continue
        if before is None or apps is None or before == row.access:
            continue
        if before in (acc.LOGIN, acc.EVERYONE) and row.access in acc.OPEN:
            add_event(
                session, now, "access_removed", "warning", label,
                f"{label} is no longer behind a Cloudflare Access login.",
                access=row.access,
            )  # fmt: skip
        elif before in acc.OPEN and row.access in (acc.LOGIN, acc.EVERYONE):
            add_event(
                session, now, "access_added", "info", label,
                f"{label} is now behind Cloudflare Access ({row.access_app}).",
                access=row.access,
            )  # fmt: skip
    return flagged


# --- LAN ports -------------------------------------------------------------------------


def _lan_row(session: Session, rows: dict, port: int, proto: str, now: datetime) -> LanPort:
    row = rows.get((port, proto))
    if row is None:
        row = LanPort(
            port=port, proto=proto, via_docker=False, via_scan=False, open=False,
            first_seen=now, last_seen=now,
        )  # fmt: skip
        session.add(row)
        rows[(port, proto)] = row
    return row


def _update_open(session: Session, row: LanPort, now: datetime, baseline: bool) -> None:
    was = row.open
    row.open = row.via_docker or row.via_scan
    if row.open:
        row.last_seen = now
    if row.open == was or baseline:
        return
    label = f"{row.port}/{row.proto}"
    who = f" ({row.container_name})" if row.via_docker and row.container_name else ""
    if row.open:
        add_event(
            session,
            now,
            "lan_port_opened",
            "warning",
            label,
            f"Port {label} is open on the NAS{who}.",
            container=row.container_name if row.via_docker else None,
        )
    else:
        add_event(
            session, now, "lan_port_closed", "info", label, f"Port {label} closed on the NAS."
        )


def store_docker_ports(
    session: Session, containers: list[Container], now: datetime, baseline: bool
) -> None:
    """Ports published by running containers."""
    rows = {(r.port, r.proto): r for r in session.scalars(select(LanPort))}
    current = {(p.port, p.proto): c for c in containers if c.running for p in c.ports}
    for (port, proto), c in current.items():
        row = _lan_row(session, rows, port, proto, now)
        row.via_docker, row.container_name, row.container_image = True, c.name, c.image
        _update_open(session, row, now, baseline)
    for key, row in rows.items():
        if key not in current and row.via_docker:
            row.via_docker = False
            _update_open(session, row, now, baseline)


def store_scan(
    session: Session, scanned: Iterable[int], open_ports: set[int], now: datetime, baseline: bool
) -> None:
    """The LAN scan's result: ``open_ports`` among ``scanned`` (TCP)."""
    rows = {(r.port, r.proto): r for r in session.scalars(select(LanPort))}
    for port in open_ports:
        row = _lan_row(session, rows, port, "tcp", now)
        row.via_scan = True
        _update_open(session, row, now, baseline)
    for port in set(scanned) - open_ports:
        row = rows.get((port, "tcp"))
        if row is not None and row.via_scan:
            row.via_scan = False
            _update_open(session, row, now, baseline)


def tunneled_ports(hostnames: Iterable[Hostname], nas_host: str | None) -> dict[int, list[str]]:
    """NAS TCP ports that an ingress rule sends traffic to -> those hostnames. Every other
    open port is reachable on the LAN only (unless the WAN check sees it)."""
    out: dict[int, list[str]] = {}
    for h in hostnames:
        if not (h.active and h.in_ingress):
            continue
        target = parse_service(h.service)
        if target and is_nas(target[0], nas_host):
            out.setdefault(target[1], []).append(h.hostname + h.path)
    return out


# --- WAN -------------------------------------------------------------------------------


def store_wan(session: Session, report: WanReport, now: datetime) -> list[int]:
    """Returns the newly opened ports. Nothing should be open on the WAN, so there's no
    baseline: every open port is an event, and critical when it's also open on the NAS (a
    router port forward, most likely)."""
    rows = {r.port: r for r in session.scalars(select(WanPort))}
    lan_open = set(
        session.scalars(select(LanPort.port).where(LanPort.open, LanPort.proto == "tcp"))
    )
    opened = []
    for port in report.ports:
        row = rows.get(port)
        if row is None:
            row = WanPort(port=port, open=False, first_seen=now)
            session.add(row)
        if not row.open:
            opened.append(port)
            on_nas = port in lan_open
            add_event(
                session,
                now,
                "wan_port_opened",
                "critical" if on_nas else "warning",
                str(port),
                f"Port {port} is open to the internet on {report.ip}"
                + (" and open on the NAS: check the router's port forwards." if on_nas else "."),
                ip=report.ip,
                on_nas=on_nas,
            )
        row.open, row.last_seen = True, now
    for port, row in rows.items():
        if row.open and port not in report.ports:
            row.open = False
            add_event(
                session,
                now,
                "wan_port_closed",
                "info",
                str(port),
                f"Port {port} is no longer seen open on {report.ip}.",
                ip=report.ip,
            )
    return opened
