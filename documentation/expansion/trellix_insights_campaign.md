# Trellix Insights Campaign

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Find an Insights campaign by UUID or exact name and retrieve its indicators. Run `trellix_insights_campaign` on `uuid`, `campaign-name` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. The default scope is `ins.user`. Set `insights_scope` to `ins.suser` or `ins.ms.r` if required by your subscription.

Links the campaign report to file hashes, IPs, domains, mutexes and URLs. Name lookups must match one campaign. The IOC query reads at most four pages of 25 entries. Returns report, domain-ip, file, mutex and url objects.

Campaigns and indicators retain their own observation dates. The campaign's `updated-on` is an edit date. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/insights/yaml/campaigns.yaml)
