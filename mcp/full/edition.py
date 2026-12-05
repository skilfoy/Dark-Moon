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
    "metrics": "Severity counts only. No evidence",
    "engagements": "Local pentest-on-demand queue",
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
        "version": "0.1.0",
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
