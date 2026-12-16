# Microsoft Graph Defender Incident

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management)

Enable `microsoft_graph_incident` with **SecurityIncident.Read.All**. Provide a Microsoft Graph `token` or configure `tenant_id`, `client_id` and `client_secret` for the application credentials flow. The module uses the global Microsoft Graph v1.0 endpoint.

Run the expansion on a `text` attribute containing a Graph incident ID. The module requests `$expand=alerts` and links the `incident` to up to 100 returned `edr-report` objects. Each report includes its Graph alert ID. A comment flags additional results. No further pages or alert evidence are fetched.

Each alert uses its own `firstActivityDateTime` and `lastActivityDateTime`. The incident keeps only its own explicit observation or activity dates. Creation and last update times describe case management and are excluded. The module sets native `first_seen` and `last_seen` on objects and their attributes when available. It preserves partial dates and leaves the original attribute unchanged.

The lookup sends the attribute value to Microsoft. Derived attributes use `to_ids=false`. Review the results and sharing permissions before distributing the event.

[security-incident-get](https://learn.microsoft.com/en-us/graph/api/security-incident-get?view=graph-rest-1.0) · [security-incident](https://learn.microsoft.com/en-us/graph/api/resources/security-incident?view=graph-rest-1.0)
