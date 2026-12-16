# Microsoft Graph Threat Intelligence Article

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Enable `microsoft_graph_article` with **ThreatIntelligence.Read.All**. Provide a Microsoft Graph `token` or configure `tenant_id`, `client_id` and `client_secret` for the application credentials flow. The module uses the global Microsoft Graph v1.0 endpoint.

Use a `text` attribute containing the Graph article ID for a report and up to 50 indicators from the first page. A `malware-type`, `domain` or `hostname` attribute runs a single-term search and returns up to ten report summaries. The report comment includes the ID for a subsequent lookup.

For ID lookups, the module retrieves the related indicators in a second request. It maps hostnames and IPs to `domain-ip`, recognized hashes to `file`, and web URLs to `url`. Other artifacts use `annotation`. The indicator window takes precedence over the underlying artifact window. A comment flags truncation. Search results omit indicators.

The article creation and update timestamps appear in the report comment. They never supply observation dates. Linked indicators retain their own windows. The module sets native `first_seen` and `last_seen` on objects and their attributes when available. It preserves partial dates and leaves the original attribute unchanged.

The lookup sends the attribute value to Microsoft. Derived attributes use `to_ids=false`. Review the results and sharing permissions before distributing the event.

[security-article-get](https://learn.microsoft.com/en-us/graph/api/security-article-get?view=graph-rest-1.0) · [security-article-list-indicators](https://learn.microsoft.com/en-us/graph/api/security-article-list-indicators?view=graph-rest-1.0) · [security-threatintelligence-list-articles](https://learn.microsoft.com/en-us/graph/api/security-threatintelligence-list-articles?view=graph-rest-1.0)
