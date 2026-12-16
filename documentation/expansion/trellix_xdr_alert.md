# Trellix XDR Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents)

Retrieve an XDR alert by UUID. Run `trellix_xdr_alert` on `uuid` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `xdr.alr.r`.

Includes the alert name, message, rule, risk, status and ATT&CK identifiers. Excludes assignee details and analyst notes. Returns edr-report objects.

Uses the alert `time` for both bounds of the observation. Alert creation and status updates are administrative dates. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/xdr/yaml/xdr-alert.yaml)
