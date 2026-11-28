# Notifications

Traffic Cop sends alerts through [Apprise](https://github.com/caronc/apprise/wiki), so email,
ntfy, Discord, Pushover and the rest all work the same way. Nothing is sent until
`TCOP_APPRISE_URLS` is set.

## Email (Gmail)

1. Turn on 2-step verification for the Google account, then make an **app password**
   (Google Account → Security → App passwords). Use it, not your account password.
2. Set `TCOP_APPRISE_URLS=mailto://you:app-password@gmail.com` in Portainer (or `.env`).
   To send to another address, add `?to=someone@example.com`.
3. Set `TCOP_PUBLIC_URL` to the address you open the app at (`http://nas:8020`), so each
   message links to the finding or page it's about.
4. Open **Status → Notifications → Send a test**. The result, and every message sent or
   tried since, is listed there.

Several services: separate the URLs with commas.

## What's sent

The watcher checks every 30 seconds. Each kind is batched: everything waiting goes out
together, in one message.

| Message | When | Setting |
|---|---|---|
| Findings | An IP or hostname opens a finding, reopens one after it was acknowledged, or turns malicious. With the IP's country, network, hostnames, request count, the top reasons and whether it was blocklisted. | `TCOP_NOTIFY_MIN_VERDICT` (`suspicious` or `malicious`) |
| Exposure changes | A hostname added or removed, a tunnel down, a port newly open on the NAS or the WAN IP, stale DNS. | `TCOP_NOTIFY_EXPOSURE` (`info`, `warning`, `critical`, `off`) |
| Health | A check (Cloudflare ingest, tunnels, feeds, the backup, ...) has been in warning or error for 30 minutes, or no backup was made for twice the backup interval; and again when it's fixed. | always |
| Daily digest | Once a day at `TCOP_DIGEST_HOUR` local time (the `TZ` variable): requests, distinct IPs, top countries and IPs, new findings, open findings, exposure changes. | `TCOP_NOTIFY_DIGEST=true` |

Each finding alerts once per opening: the next detection pass seeing the same IP sends
nothing, and acknowledging it sends nothing.

## Limits

- **At most `TCOP_NOTIFY_MAX_PER_HOUR` messages an hour** (default 10). Failed tries count,
  so a broken mail server isn't hammered. What's left waits and goes out together later.
  The test button doesn't count.
- **Nothing stale:** anything that waited more than two days (notifications were off, or
  the cap held it) is dropped rather than sent.
- The log keeps `TCOP_FINDING_RETENTION_DAYS` of messages.

Messages carry IPs, hostnames, request paths summarized by the rules, and countries: never
the feed token, passwords or request bodies.
