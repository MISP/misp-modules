# Microsoft Graph Defender Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents)

Enable `microsoft_graph_alert` with **SecurityAlert.Read.All**. Provide a Microsoft Graph `token` or configure `tenant_id`, `client_id` and `client_secret` for the application credentials flow. The module uses the global Microsoft Graph v1.0 endpoint.

Run the expansion on a `text` attribute containing the Graph alert ID from `alerts_v2`. The ID can come from an incident’s linked `edr-report`. The result links the alert to up to 100 evidence entries. Supported evidence covers devices, files, processes, IPs, DNS, URLs, accounts, mailboxes, messages and registry keys or values.

Alert `firstActivityDateTime` and `lastActivityDateTime` apply to the alert alone. Evidence keeps its own observation fields. File and process details, account identifiers and email metadata may be sensitive. The module skips unsupported evidence types and flags omitted entries in the report comment. The module sets native `first_seen` and `last_seen` on objects and their attributes when available. It preserves partial dates and leaves the original attribute unchanged.

The lookup sends the attribute value to Microsoft. Derived attributes use `to_ids=false`. Review the results and sharing permissions before distributing the event.

[security-alert-get](https://learn.microsoft.com/en-us/graph/api/security-alert-get?view=graph-rest-1.0) · [security-alertevidence](https://learn.microsoft.com/en-us/graph/api/resources/security-alertevidence?view=graph-rest-1.0)
