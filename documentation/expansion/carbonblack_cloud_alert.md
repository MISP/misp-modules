# Carbon Black Cloud Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a Carbon Black Cloud alert by its alert ID. Run `carbonblack_cloud_alert` on `uuid`, `text` attributes.

## Configuration

Set `MISP_CARBONBLACK_CLOUD_URL` in the misp-modules service environment to your regional HTTPS API origin, for example `https://defense.conferdeploy.net`. Configure `org_key`, `api_id` and `api_secret` in MISP. Grant `org.alerts` READ.

## Results

Returns an EDR report with the device, alert type, severity and workflow status. Links the process and executable hashes when available. Excludes user details and alert notes.

Use `uuid` for a UUID or `text` for an opaque alert ID. The report uses the first and last event times, falling back to the detection time when both are missing.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/) · [Authentication](https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/)
