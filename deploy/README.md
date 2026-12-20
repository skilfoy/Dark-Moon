# Deploy

This fork does not use a Darkmoon license key. The command center listens on `127.0.0.1:8787` unless you put a reverse proxy in front of it.

## Single node

```bash
sudo install -d -o "$USER" -m 0700 /var/lib/darkmoon
export DARKMOON_DATA_DIR=/var/lib/darkmoon
export DARKMOON_EDITION=full
export DARKMOON_PRIVACY_AUDIT=1
python3 tools/darkmoon_doctor.py --data-dir "$DARKMOON_DATA_DIR" --fix
# install deploy/darkmoon-full.service, then:
sudo systemctl enable --now darkmoon-full.service
```

TLS terminates in Caddy. [Caddyfile](Caddyfile) uses Caddy's internal CA and proxies to loopback only. For a public name, replace `tls internal` with a certificate you control.

Backups:

```bash
python3 tools/darkmoon_ops.py backup --data-dir /var/lib/darkmoon
python3 tools/darkmoon_ops.py restore --data-dir /var/lib/darkmoon --archive /var/lib/darkmoon/full/backups/darkmoon-backup-....tar.gz --confirm
```

Restore refuses to run without `--confirm`. The previous data directory is renamed, not deleted.

`update` fast-forwards `origin/master` only. A dirty tree or a diverged history is refused. It takes a backup first and resets the code if the data directory is unhealthy afterwards. It does not merge upstream for you when this fork has its own commits; that still needs a reviewed merge.

## Docker

```bash
docker compose -f docker-compose.full.yml up -d
```

The container is read-only except for the data volume, drops all capabilities, and restarts unless stopped. The published port is loopback.

## Cloud-init

[cloud-init.yaml](cloud-init.yaml) is the same user-data for AWS, Azure, GCP, and OVH. It clones this fork and starts the systemd unit. It does not set `DARKMOON_LICENSE_KEY`.

Air-gapped hosts should not run that clone. Load images yourself, then:

```bash
./install-airgap.sh
docker compose -f docker-compose.yml -f docker-compose.airgap.yml up -d
```

`pull_policy: never` means a missing image fails closed instead of downloading one.
