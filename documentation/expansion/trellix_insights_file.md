# Trellix Insights File

**Topics** [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Look up a file by MD5 or SHA-256 in Trellix Insights. Run `trellix_insights_file` on `md5`, `sha256` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. The default scope is `ins.user`. Set `insights_scope` to `ins.suser` or `ins.ms.r` if required by your subscription.

Retrieves the available file hashes, size and classification without uploading file contents. Returns file objects.

Uses `first-seen` for `first_seen` and preserves `last-seen` when supplied. Numeric times support Unix seconds and milliseconds. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/insights/yaml/artefactsFiles.yaml)
