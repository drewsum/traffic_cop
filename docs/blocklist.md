# Blocklist

Every IP with a **malicious** [finding](detection.md) goes on the blocklist, along with any
IP or range you add by hand. Nothing blocks anything on its own: the list is something to
enforce. Behind a Cloudflare Tunnel, Cloudflare is the only place a block can work, since a
router never sees the visitors. So the blocklist can be:

- **synced to a Cloudflare custom IP list**, which one WAF rule blocks (below), or
- **published as a feed** of one IP or CIDR per line, for anything that subscribes to URL
  lists.

## Entries

| Source | Added | Removed |
|---|---|---|
| **auto** | when an IP's finding turns malicious, or is suspicious with AbuseIPDB confidence ≥ `TCOP_BLOCK_MIN_ABUSE_SCORE` (80; 0 turns this off) | `TCOP_BLOCK_TTL_DAYS` (30) after the IP was last seen. Seen again, the expiry moves |
| **manual** | by hand (`POST /api/blocklist`), optionally expiring after some days | by hand, or at its expiry |

Removing an automatic entry by hand keeps it off: it comes back only if the IP's finding
scores again (it reopens or gets worse). Adding an automatic entry's IP by hand makes it a
manual entry that doesn't expire.

Entries have to be public addresses (nothing else reaches a tunnel), and ranges no wider
than a Cloudflare list takes: IPv4 /8, IPv6 /12.

## The allowlist always wins

Nothing allowed is ever blocked, or scored by detection:

- the allowlist (`POST /api/allowlist`)
- `TCOP_ALLOW_IPS`
- the NAS's own WAN IP, from the [WAN check](exposure.md)

A blocked IP inside an allowed network is left out of the feed and the Cloudflare list, and
a blocked range containing an allowed address is split around it. The entry itself stays,
marked `allowed`.

## The feed

Set `TCOP_FEED_TOKEN` to a long random value (`openssl rand -hex 24`), then subscribe to

    http://<nas>:8020/feed/blocklist.txt?token=<token>

or send the token as `Authorization: Bearer <token>`. The feed doesn't use the UI password,
and the UI password doesn't open the feed. Without `TCOP_FEED_TOKEN` it doesn't exist (404).
A client that sends ten wrong tokens is locked out for a few minutes. The token is
blanked out of the access log.

## Cloudflare sync

Off until `TCOP_CF_BLOCK_LIST_ID` is set. Then, after every detection run, Traffic Cop adds
and removes items so the list matches the blocklist.

1. **Token**: give `TCOP_CF_API_TOKEN` the **Account → Account Filter Lists: Edit**
   permission ([Cloudflare](cloudflare.md)).
2. **Create the list**: dashboard → **Manage Account → Configurations → Lists → Create new
   list**. Name it `traffic_cop_block`, content type **IP**.
3. **Copy its ID** into `TCOP_CF_BLOCK_LIST_ID`. It's the last part of the list's URL in the
   dashboard (`.../configurations/lists/<id>`).
4. **Block it**: for each zone, **Security → WAF → Custom rules → Create rule**, with the
   expression

       (ip.src in $traffic_cop_block)

   and the action **Block**. Lists belong to the account, so one list serves every zone, but
   each zone needs its own rule. Until the rule exists, the list blocks nothing.

Only items Traffic Cop added (their comment starts with `traffic_cop`) are ever removed, so
you can add your own items to the same list. The Free plan allows 10,000 list items; if the
blocklist grows past `TCOP_CF_BLOCK_LIST_MAX` (10,000), manual entries go in first and the
rest are left out, and the `block_sync` health check turns to a warning.

The `blocklist` health check counts the entries; `block_sync` shows the last sync, or why it
failed.

## API

| Request | Does |
|---|---|
| `GET /api/blocklist` | Entries in force, how many lines the feed has, and the last Cloudflare sync |
| `POST /api/blocklist` | Blocks `{"network": "...", "reason": "...", "expires_days": 7}` (reason and expiry optional) |
| `DELETE /api/blocklist/<id>` | Unblocks |
| `GET /api/allowlist` | The allowlist, plus `TCOP_ALLOW_IPS` and the WAN IP (those can't be removed here) |
| `POST /api/allowlist` | Allows `{"network": "...", "note": "..."}` |
| `DELETE /api/allowlist/<id>` | Removes an allowlist entry |
| `GET /feed/blocklist.txt` | The feed (token, not login) |
