# Dark Moon Full (this fork)

Independent command center for the [skilfoy/Dark-Moon](https://github.com/skilfoy/Dark-Moon) fork of Darkmoon Community (AGPL-3.0).

This is **not** Darkmoon Pro. It does not talk to portal.dark-moon.org, it does not check a hardware-bound license, and it is not a copy of ASC-IT's closed source. The Darkmoon name and the Pro screenshots in the README belong to their project. Do not present this fork as the official product.

Use it only against systems you are authorised to test. The offensive engine is unchanged: the model still goes through MCP and never gets a shell.

## Run

From `mcp/`, with the Community data directory if you already have campaigns:

```bash
export DARKMOON_DATA_DIR="$PWD/../darkmoon-settings"
export DARKMOON_SECRET_KEY="$(openssl rand -hex 32)"
python -m full
```

Open `http://127.0.0.1:8787`. The first visit creates the owner account. After that, bootstrap is closed.

Inside a rebuilt opencode image the same server is `darkmoon-full`.

`darkmoon.sh` sources `darkmoon-settings/full/provider.env` (mode 0600) when that file exists and passes only the allowlisted model variables into the toolbox container. The next `./darkmoon.sh` picks them up. Nothing rebuilds the image.

## What this edition does

| Commercial surface | Here |
|---|---|
| Web dashboard | Local UI: overview, findings, zone map, attack paths, reports, replay, frameworks, people, scheduler |
| REST `/api/v1` | Projects, campaigns, findings, reports, run queue, scheduler, retest, treatment, remediation, credentials, webhooks, metrics, SSE |
| Live timeline | `GET /api/v1/campaigns/{id}/live` is SSE of agent and execution rows. Tool stdout is not included |
| Map | Canvas zone rings, plus a WebXR button that asks `navigator.xr` for an immersive session. No CDN |
| Fix first | `POST /api/v1/campaigns/{id}/fix-first` runs `attack_paths.simulate`. A simulation is not a retest and does not change findings |
| Frameworks | Local assessment already produced by `framework_local` |
| Replay | Read-only timeline from the live ledger and `agents_dispatched` |
| PDF | Clear A4 text. `?password=` adds a standard security handler, revision 2 (40-bit RC4), not AES-256 |
| Programme templates | HackerOne and Bugcrowd drafts. Evidence is not auto-pasted into them |
| Maintenance windows | API launches are refused outside the policy unless an admin records an override |
| Retest | A completed retest verifies an "applied" treatment action only when coverage was met |
| Remediation | Review packets from remediation text already on the finding. `POST .../remediation/{id}/push` opens a **draft** pull request of that review only when `confirm` is true. Nothing is merged |
| Sandbox | Operator `.darkmoon/repro.json` HTTP probes (path regex, no shell). Docker argv binds `127.0.0.1` and `--rm`. Docker is not started unless `run` is true |
| Extra MCP tools | `dashboard_list_findings`, `record_evidence_annotations`, `dashboard_link_pr`, `remediation_run` |
| Multi-seat and branding | Workspaces, roles, seat cap (max 100), report name and footer, member email |
| OIDC | Authorize URL plus code exchange. State is single-use. The email must already be a member. Strangers are not created |
| Execution ledger | Tool name, exit code, session. Command text is not stored. Written only when `DARKMOON_DATA_DIR` is set |
| Privacy audit | Placeholder and category on rehydrate, and a withheld marker if the output filter fails. Values are not stored. On when `DARKMOON_EDITION=full` or `DARKMOON_PRIVACY_AUDIT=1` |
| Attack paths | A path is evidence-backed only if `api.edge_verifier` can say so from server-recorded executions |
| Webhooks | Registration, HMAC of the exact JSON body, and delivery. Evidence, request, response, and secret fields are stripped before the body is signed |
| Metrics | Severity counts. Prometheus text at `/api/v1/metrics/prometheus` |
| Provider | `PUT /api/v1/providers` writes allowlisted keys. API keys are stored in `provider.env`; the API response only says `set` |
| Engagements | Local pentest-on-demand queue |
| n8n | Source node in `integrations/n8n` (metrics, campaigns, retest). It is not a compiled or published package |
| Grafana | `integrations/grafana/darkmoon-full.json` scrapes `darkmoon_findings` |
| CI gate | `integrations/ci/darkmoon_gate.py` fails a job on severity counts. Workflow is `workflow_dispatch` only |
| Doctor | `tools/darkmoon_doctor.py`. `--fix` creates the data layout and a 0600 secret file if needed. It never deletes campaigns |
| Node ops | `tools/darkmoon_ops.py` backup, restore (`--confirm` only; the previous directory is kept), and `update` (fast-forward only, backup first, reset the code if health fails) |
| Health | `GET /healthz` and `GET /readyz` return ok or 503 and nothing else. `GET /api/v1/system/health` is the admin report |
| Posture | `GET /api/v1/campaigns/{id}/posture` returns the community Cyber Score grade and severity bands. It does not mark a path proven |
| Scope | `PUT /api/v1/scope` sets the hosts an operator may launch. An empty policy does not change older launches. The maintenance window and the operator role are still required |
| Run binding | A queued launch carries `DARKMOON_CAMPAIGN_FRAG`, the same 8-hex key the Community engine uses so one run cannot write into another campaign |
| Score drift | Each scheduler tick stores the Cyber Score. A drop is sent to webhooks as campaign id, previous score, and delta. No evidence |
| Fix gate | `POST .../fix-review` checks that an operator diff is a short unified diff with safe relative paths. It does not apply that diff to a repository and it does not rebuild a container. Only when `run` is true does it repeat the recorded HTTP probe on `127.0.0.1`, and it does not follow redirects. A draft pull request is possible only after that probe is closed and `confirm` is true. Nothing is merged |
| Live findings | `GET .../live-findings` streams finding id, severity, and status. The HTML report page redacts evidence-shaped sections |
| Models | `POST .../models` records a model name against a finding. No prompt and no evidence. A completed retest sets `retest_coverage_met` for that campaign |
| Signed backup | `tools/darkmoon_ops.py backup` writes a `.sig` HMAC. `restore` refuses a missing or wrong signature. `drill` extracts the latest backup to a temp directory and deletes it |
| Supervisor | `tools/darkmoon_supervisor.py restart control` or `toolbox` prints the command. `--apply` runs it. It never starts `./darkmoon.sh` |
| Air gap | `install-airgap.sh` refuses `DARKMOON_LICENSE_KEY` and `--pull`. `docker-compose.airgap.yml` sets `pull_policy: never` |
| Cloud | `deploy/cloud-init.yaml` clones this fork, creates `/var/lib/darkmoon` mode 0700, and enables `darkmoon-full.service`. It does not install a license key. Do not use that clone path for an air-gapped host |
| Compose | `docker-compose.full.yml` binds the command center to `127.0.0.1:8787`, drops capabilities, sets a memory cap, and health-checks `/healthz`. Put [deploy/Caddyfile](../deploy/Caddyfile) in front of it |

`POST /api/v1/run` records the launch and prints the `./darkmoon.sh` line. It does not start the toolbox by itself.

Cookie-authenticated writes need `X-CSRF-Token`. Bearer tokens skip CSRF. Passwords are scrypt. Secrets are sealed with the stdlib HMAC-SHA256 stream cipher (`DARKMOON_SECRET_KEY` or a 0600 file). Roles: viewer < operator < admin < owner.

## Explicitly not in this edition

No Cryptolens license, no phone-home, no hardware dongle, no auto-merge, no shell in the sandbox, no invented evidence-backed attack paths. The commercial anti-tamper watchdog is not reimplemented on purpose. The PDF password is the old revision-2 handler, not AES-256.
