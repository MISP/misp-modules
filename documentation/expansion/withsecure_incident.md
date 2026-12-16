# WithSecure Elements Incident

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a Broad Context Detection (BCD) by incident UUID. Returns the BCD name, severity, risk score, categories, sources, investigation status and resolution.

## Configuration

Create [Elements API credentials](https://connect.withsecure.com/getting-started/elements/) with the `connect.api.read` scope. Set `client_id` and `client_secret` for `withsecure_incident`. Set `organization_id` to an organization UUID to select the scope. Leaving it blank uses the client's default organization, which may include child companies.

## Lookup

Use the `incidentId` UUID from an EDR security event as a `uuid` or `text` attribute. The shorter `incidentPublicId` shown in the portal cannot be used for this query. The module sends the UUID to [GET /incidents/v1/incidents](https://connect.withsecure.com/api-reference/elements/#get-/incidents/v1/incidents).

The `incident` object records the public ID in its comment. It omits the editable incident description. The portal's Detected time (`createdTimestamp`) supplies `first_seen` on the incident and its attributes. The API supplies no last activity time. Edits can change `updatedTimestamp`, so `last_seen` stays unset.

## Result handling

Derived attributes have `to_ids=false`. Empty result lists produce a linked annotation. Queries exceeding 100 records or 10 pages return an error without partial results.
