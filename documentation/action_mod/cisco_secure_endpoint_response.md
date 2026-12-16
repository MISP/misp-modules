# Cisco Secure Endpoint Response

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Select one MISP event. Set `operation` and `target` in the workflow action.
The default `dry_run=true` previews locally. Set it to `false` to call the API.

| Operation | Target | Result |
| --- | --- | --- |
| `isolate`, `release` | Connector GUID | Requested isolation change and Cisco-reported state |
| `status` | Connector GUID | Cisco-reported isolation state |
| `move_group` | Connector GUID | Requested move to the configured destination group |
| `block_hash`, `unblock_hash` | SHA-256 digest | Acknowledged Simple Custom Detection entry change |

Set `CISCO_SECURE_ENDPOINT_CLIENT_ID` and `CISCO_SECURE_ENDPOINT_API_KEY` on
the module server. Set `CISCO_SECURE_ENDPOINT_URL` to your region's HTTPS API
origin when it differs from `https://api.amp.cisco.com`. Configure
`CISCO_SECURE_ENDPOINT_GROUP_GUID` for `move_group` and
`CISCO_SECURE_ENDPOINT_SCD_GUID` for the two hash operations. Use a Simple
Custom Detection list assigned to the intended endpoint policies.

The response returns a dated annotation linked to the MISP event. For queued
operations, `requested` records the API acknowledgement. Read the connector's
status to confirm application. Observation dates record the API exchange.
[Cisco Secure Endpoint API](https://developer.cisco.com/docs/secure-endpoint/) · [Isolation examples](https://github.com/CiscoSecurity/amp-01-isolation)
