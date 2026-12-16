# Trellix EDR Investigation

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a Trellix EDR investigation by UUID. Run `trellix_edr_investigation` on `uuid` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `mi.user.investigate`.

Returns the investigation name, ID, summary, case type, priority and status. Excludes ownership and evidence details. Returns forensic-case objects.

The administrative `created` and `lastModified` fields do not establish when the activity was observed. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/edr/yaml/investigations.yaml)
