# Trellix ePO Device

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up ePO devices by computer name, IP, agent UUID or numeric device ID. Run `trellix_epo_device` on `hostname`, `ip-src`, `ip-dst`, `uuid`, `counter` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `epo.device.r`.

Checks exact matches locally and returns identifiers, network addresses, OS and management state. Reads up to four pages of 25 devices. Returns device objects.

Inventory fields `nodeCreatedDate` and `lastUpdate` are administrative timestamps. Only explicit observation bounds become sightings. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/manageability_and_automation/yaml/v2-devices.yaml)
