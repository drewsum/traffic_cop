# Backups and restore

## What's backed up

The `backup` service dumps the database with `pg_dump` into `<TCOP_DATA_DIR>/backups`: 30 days
of traffic, Cloudflare's security events, the exposure inventory and its history, findings and
their acknowledgements, the blocklist and allowlist, IP intel (GeoIP and AbuseIPDB answers),
health and the notification log.

**Not in the dumps:**
- **The downloaded threat feeds.** The watcher downloads them again within minutes of a
  restore.
- **The GeoIP databases.** They live in the `geoip` volume and are downloaded again if lost.
- **The stack's environment variables** (passwords, the Cloudflare token, the feed token,
  Apprise URLs). Keep a copy somewhere safe, such as a password manager.

Details:
- **Names.** Files are named for when they were made, e.g. `tcop-20261128T020000Z.dump`
  (UTC), in pg_dump's compressed custom format.
- **When.** A dump is made when the newest is older than `TCOP_BACKUP_INTERVAL_HOURS` (24), so
  restarting the stack doesn't add extra ones.
- **How many.** The newest `TCOP_BACKUP_KEEP` (14) are kept; older ones are deleted.
- **Who can read them.** The directory and files are readable by the tcop user (uid 10001)
  only.
- **Health.** Each run's result shows under **Status** as *The database backup*. A failed
  backup is tried again an hour later. An alert goes out if it keeps failing, or if no backup
  has been made for two intervals (the backup container stopped), and another when it works
  again.

The dumps sit on the same pool as the database. To survive losing the pool, include the dataset
in a TrueNAS replication or cloud sync task. Cloudflare keeps 31 days of traffic itself, so a
fresh database backfills it ([cloudflare.md](cloudflare.md)), but findings, acknowledgements,
manual blocklist entries and the exposure history exist only here.

### A backup now

```sh
sudo docker exec -u tcop traffic_cop-backup-1 tcop backup --once
```

Portainer names the containers after the stack, here `traffic_cop`; `sudo docker ps` lists
them.

## Restoring

A restore **replaces** the database with the dump's contents. Everything recorded since that
dump is lost, so take a fresh backup first if the current data is worth anything. A dump from
an older Traffic Cop is fine: the restore runs the migrations afterwards.

1. **Stop the api and watcher,** so nothing writes while the database is replaced. The restore
   refuses to start while anything else is connected.

   ```sh
   sudo docker stop traffic_cop-api-1 traffic_cop-watcher-1
   ```

2. **Pick a dump** and restore it from the backup container, as the tcop user (the container's
   root has no capabilities and can't read the files):

   ```sh
   sudo docker exec -u tcop traffic_cop-backup-1 ls -l /backups
   sudo docker exec -u tcop traffic_cop-backup-1 tcop restore /backups/tcop-20261128T020000Z.dump --yes
   ```

   It drops and recreates the database, restores the dump, then runs the migrations, and stops
   at the first error with what failed. Without `--yes` it only says what it would do.

3. **Start them again:**

   ```sh
   sudo docker start traffic_cop-watcher-1 traffic_cop-api-1
   ```

   The watcher picks up Cloudflare traffic from where the dump's cursor left off (up to 31 days
   back) and downloads the threat feeds again.

To restore a dump from elsewhere, copy it into `<TCOP_DATA_DIR>/backups` and make it readable
by uid 10001 (`chown 10001` it).

### Trying a dump without touching the live data

`--database` restores into a separate database instead. It's created (or replaced) and then
left alone; the app keeps running on its own. Look around with `psql`, then drop it:

```sh
sudo docker exec -u tcop traffic_cop-backup-1 tcop restore /backups/<file> --database tcop_restore_test
sudo docker exec traffic_cop-db-1 psql -U <POSTGRES_USER> -d tcop_restore_test -c "SELECT count(*) FROM findings"
sudo docker exec traffic_cop-db-1 psql -U <POSTGRES_USER> -d postgres -c "DROP DATABASE tcop_restore_test WITH (FORCE)"
```

## Exports

**Traffic → Export** gives the request log as CSV or JSON, for spreadsheets and other tools.
Use the dumps for restoring.
