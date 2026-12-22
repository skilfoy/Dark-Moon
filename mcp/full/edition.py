"""Edition manifest. No license server, no hardware dongle, no phone-home."""

from __future__ import annotations

FEATURES = {
    "web_dashboard": "Local command center over the JSON campaign store",
    "rest_api": "REST /api/v1 for the same store",
    "sse": "Server-sent audit and posture events",
    "scheduler": "One-shot and recurring campaign launches",
    "maintenance_windows": "API launches refused outside the policy unless overridden",
    "retest": "Retest records; treatment is verified only after coverage is met",
    "remediation": "Defensive fix packets and pull-request links. Never auto-merged",
    "reports_html": "Report page rendered from the stored Markdown",
    "reports_pdf": "A4 PDF from the same report text",
    "report_templates": "HackerOne and Bugcrowd submission drafts",
    "attack_path_ledger": "Ingest server execution lines and qualify with edge_verifier",
    "credentials": "Push tokens sealed at rest, returned only as a hint",
    "sso_oidc": "OIDC authorization-code start and callback",
    "multi_seat": "Workspaces, roles, seat cap",
    "branding": "Report name, accent, footer",
    "webhooks": "HMAC-signed webhook registrations",
    "metrics": "Severity counts only. Bodies are not exported",
    "engagements": "Local pentest-on-demand queue",
    "live_sse": "Campaign timeline over SSE. Tool output is not streamed",
    "fix_first": "Attack-path simulation of a candidate fix. Not a completed retest",
    "replay": "Read-only agent and execution timeline",
    "frameworks": "Local framework assessment already computed by the engine",
    "password_pdf": "Optional PDF password using the standard revision-2 handler",
    "oidc_callback": "Authorization-code exchange mapped onto an existing member",
    "forge": "Draft review pull requests, only when confirm is true. Never merged",
    "sandbox": "Operator HTTP repro probes. No shell",
    "privacy_audit": "Placeholder rehydration notes. Values are not stored",
    "execution_ledger": "Tool name, exit code, and session. Command text is not stored",
    "provider_switch": "Allowlisted model endpoint written to provider.env for the next launch",
    "doctor": "Read-only appliance checks. --fix only creates missing directories",
    "airgap": "Compose file that never pulls. No license key",
    "ci_gate": "Fail a pipeline on severity counts from the metrics JSON",
    "grafana": "Prometheus dashboard of severity gauges",
    "n8n": "Source node for metrics, campaigns, and retest. Not a published package",
    "health": "Public /healthz and an admin health report. No paths and no secrets",
    "backup": "Tar backups with a sha256 manifest. Restore keeps the previous data directory",
    "posture": "Community Cyber Score and severity bands. Not a compliance audit",
    "scope": "Launch allowlist of hosts, checked with the maintenance window and the operator role",
    "run_binding": "Each API launch gets a run key so toolbox writes stay in that run",
    "score_drift": "Cyber Score history. A drop is alerted as metadata only",
    "fix_gate": "A review stays a proposal until the recorded loopback probe is closed. Draft only, never merged",
    "model_record": "Which model was recorded against a finding, and whether the campaign retest met coverage",
    "signed_backup": "Backups are HMAC-SHA256 signed with the node key. A drill checks them without replacing data",
}

NOTICE = (
    "Dark Moon Full is an independent AGPL-3.0 fork of Darkmoon Community. "
    "It is not Darkmoon Pro, not licensed by ASC-IT, and it does not validate "
    "a Darkmoon license key. Assess only systems you are allowed to test."
)


def manifest() -> dict:
    return {
        "product": "Dark Moon Full",
        "edition": "full",
        "version": "0.4.0",
        "upstream": "Darkmoon Community",
        "upstream_license": "AGPL-3.0-only",
        "official_pro": False,
        "license_required": False,
        "license_server": None,
        "notice": NOTICE,
        "features": {name: True for name in FEATURES},
        "feature_notes": FEATURES,
        "mcp_tools_added": [
            "dashboard_list_findings",
            "record_evidence_annotations",
            "dashboard_link_pr",
            "remediation_run",
        ],
        "api": "/api/v1",
        "integrations": {
            "rest": "/api/v1",
            "openapi": "/api/v1/openapi.json",
            "sse": "/api/v1/events",
            "webhooks": "/api/v1/webhooks",
            "metrics": "/api/v1/metrics",
            "safe_metadata_only": True,
        },
    }
