import type { IExecuteFunctions, INodeExecutionData, INodeType, INodeTypeDescription } from "n8n-workflow";

/**
 * Talks to this fork's /api/v1. Sends the bearer token and reads severity
 * counts, campaign ids and statuses. It does not request evidence bodies.
 */
export class DarkMoonFull implements INodeType {
  description: INodeTypeDescription = {
    displayName: "Dark Moon Full",
    name: "darkMoonFull",
    group: ["transform"],
    version: 1,
    description: "Campaigns, metrics and retest queue on a self-hosted Dark Moon Full node",
    defaults: { name: "Dark Moon Full" },
    inputs: ["main"],
    outputs: ["main"],
    credentials: [{ name: "darkMoonFullApi", required: true }],
    properties: [
      {
        displayName: "Operation",
        name: "operation",
        type: "options",
        default: "metrics",
        options: [
          { name: "Metrics", value: "metrics" },
          { name: "Campaigns", value: "campaigns" },
          { name: "Queue retest", value: "retest" },
        ],
      },
      { displayName: "Campaign ID", name: "campaignId", type: "string", default: "", displayOptions: { show: { operation: ["retest"] } } },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const creds = await this.getCredentials("darkMoonFullApi");
    const base = String(creds.baseUrl || "").replace(/\/$/, "");
    const operation = this.getNodeParameter("operation", 0) as string;
    const headers = { Authorization: "Bearer " + String(creds.token || ""), Accept: "application/json" };
    let path = "/api/v1/metrics";
    let method = "GET";
    if (operation === "campaigns") path = "/api/v1/campaigns";
    if (operation === "retest") {
      path = "/api/v1/campaigns/" + encodeURIComponent(this.getNodeParameter("campaignId", 0) as string) + "/retest";
      method = "POST";
    }
    const response = await this.helpers.httpRequest({ method, url: base + path, headers, json: true, body: method === "POST" ? { reason: "n8n" } : undefined });
    return [[{ json: response }]];
  }
}
