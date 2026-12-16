# Trellix XDR Case

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management)

Look up an XDR case by numeric case ID. Run `trellix_xdr_case` on `counter` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `xdr.alr.r`.

Returns the case name, summary, description, severity, status and alert count. Omits user records, notes and entries. Returns forensic-case objects.

Case creation, edit and closure dates are workflow metadata. Only explicit observation bounds become sightings. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/xdr/yaml/case.yaml)
