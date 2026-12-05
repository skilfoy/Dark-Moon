# Cloud deploy

One cloud-init file for AWS, Azure, GCP and OVH. Pass [cloud-init.yaml](cloud-init.yaml) as user data. It clones this fork and does not set `DARKMOON_LICENSE_KEY`.

Air-gapped hosts should not run that clone. Use `install-airgap.sh` after `docker load` of images you already have, then:

```bash
docker compose -f docker-compose.yml -f docker-compose.airgap.yml up -d
```

`pull_policy: never` means a missing image fails closed instead of downloading one.

Appliance checks:

```bash
python3 tools/darkmoon_doctor.py --data-dir darkmoon-settings --fix --json
```

`--fix` creates missing directories. It does not delete campaigns.
