# Carbon Black Cloud Observation

**Topics** [Digital forensics](../mkdocs/topics.md#digital-forensics), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Find the oldest Carbon Black Cloud observation for an executable hash. Run `carbonblack_cloud_observation` on `md5`, `sha256` attributes.

## Configuration

Set `MISP_CARBONBLACK_CLOUD_URL` in the misp-modules service environment to your regional HTTPS API origin, for example `https://defense.conferdeploy.net`. Configure `org_key`, `api_id` and `api_secret` in MISP. Grant `org.search.events` READ and CREATE for detail jobs. The module polls up to six times and discards incomplete results.

## Results

Queries the observation detail API by process hash and verifies the returned digest. Links the observation ID, type and device to process and file metadata where available.

Use an executable MD5 or SHA-256. The result represents the oldest matching event available to this organization. Its device timestamp supplies both observation bounds.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/observations-api/) · [Authentication](https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/)
