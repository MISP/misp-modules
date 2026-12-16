# Carbon Black Cloud Process

**Topics** [Digital forensics](../mkdocs/topics.md#digital-forensics), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a Carbon Black Cloud process by its process GUID. Run `carbonblack_cloud_process` on `text` attributes.

## Configuration

Set `MISP_CARBONBLACK_CLOUD_URL` in the misp-modules service environment to your regional HTTPS API origin, for example `https://defense.conferdeploy.net`. Configure `org_key`, `api_id` and `api_secret` in MISP. Grant `org.search.events` READ and CREATE for detail jobs. The module polls up to six times and discards incomplete results.

## Results

Uses an Enterprise EDR process detail job to link process and parent identifiers to executable hashes. Omits command lines, user accounts and directory paths.

Use the full process GUID, for example `ABCD1234-0002b226-00001615-00000000-1d6225bbba75e5e`. Its prefix must match `org_key`. Process start and device timestamps supply the observation window.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/) · [Authentication](https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/)
