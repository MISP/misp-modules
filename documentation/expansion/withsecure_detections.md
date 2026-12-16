# WithSecure Elements Detections

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

List the detections of a Broad Context Detection (BCD) by incident UUID. Links each detection report to the reported process and executable when available.

## Configuration

Create [Elements API credentials](https://connect.withsecure.com/getting-started/elements/) with the `connect.api.read` scope. Set `client_id` and `client_secret` for `withsecure_detections`. Set `organization_id` to an organization UUID to select the scope. Leaving it blank uses the client's default organization, which may include child companies.

## Lookup

Use the `incidentId` UUID from an EDR security event as a `uuid` or `text` attribute. The module sends it to [GET /incidents/v1/detections](https://connect.withsecure.com/api-reference/elements/#get-/incidents/v1/detections).

Each `edr-report` contains the detection ID, endpoint ID and a summary of the detection. When available, a linked `process` records the PID and executable name. A `file` records the executable name, path and recognized hexadecimal hash. The module omits command lines, usernames and raw activity context.

WithSecure defines `createdTimestamp` as the first action on the host. It supplies `first_seen` on the report, linked evidence and their attributes. The API only gives a backend receipt time in `initialReceivedTimestamp`, so `last_seen` stays unset.

## Result handling

Derived attributes have `to_ids=false`. Empty result lists produce a linked annotation. Queries exceeding 100 records or 10 pages return an error without partial results.
