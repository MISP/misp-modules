# Trellix EDR Threat

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up an EDR threat by numeric threat ID. Run `trellix_edr_threat` on `counter` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `soc.act.tg`.

Links an EDR report with the threat name, severity, score and status to an optional file containing the reported hashes. Returns edr-report and file objects.

Maps `firstDetected` and `lastDetected` independently to `first_seen` and `last_seen`. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/edr/yaml/threats.yaml)
