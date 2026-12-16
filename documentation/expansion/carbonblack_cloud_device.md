# Carbon Black Cloud Device

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Look up a Carbon Black Cloud device by ID, hostname or IP address. Run `carbonblack_cloud_device` on `text`, `hostname`, `ip-src`, `ip-dst` attributes.

## Configuration

Set `MISP_CARBONBLACK_CLOUD_URL` in the misp-modules service environment to your regional HTTPS API origin, for example `https://defense.conferdeploy.net`. Configure `org_key`, `api_id` and `api_secret` in MISP. Grant `device` READ.

## Results

Returns a device with its ID as an alias, operating system, status, MAC address and last reported IP addresses. Registration and last contact define the observation window.

Supply a numeric device ID as `text` for a direct lookup. Searches compare the hostname without its domain prefix or the IP address exactly. If more than 100 candidates match the API query, use a device ID.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/) · [Authentication](https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/)
