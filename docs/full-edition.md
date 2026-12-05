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

## What the first slice actually does

| Commercial surface | Here |
|---|---|
| Web dashboard | Local UI over the existing JSON store |
| REST `/api/v1` | Projects, campaigns, findings, reports, run queue, scheduler, retest, treatment, remediation, credentials, webhooks, metrics, SSE |
| PDF and programme templates | PDF from the report text. HackerOne and Bugcrowd drafts. Evidence is not auto-pasted into them |
| Maintenance windows | API launches are refused outside the policy unless an admin records an override |
| Retest | A completed retest verifies an "applied" treatment action only when coverage was met |
| Remediation | Review packets from remediation text already on the finding. Tokens are sealed. Nothing is pushed or merged |
| Extra MCP tools | `dashboard_list_findings`, `record_evidence_annotations`, `dashboard_link_pr`, `remediation_run` |
| Multi-seat and branding | Workspaces, roles, seat cap (max 100), report name and footer |
| OIDC | Issuer settings and the authorize URL. The IdP still has to be one you run |
| Attack-path ledger | You can append execution lines. A path is evidence-backed only if `api.edge_verifier` can say so |

`POST /api/v1/run` records the launch and prints the `./darkmoon.sh` line. It does not start the toolbox by itself.

## Explicitly not in this slice

3D/WebXR map, password-encrypted PDF, a real git push, sandbox rebuild of a fix, appliance doctor, Terraform for AWS/Azure/GCP/OVH, n8n node, Grafana app. Those stay on the backlog. The commercial anti-tamper watchdog is not reimplemented on purpose.
