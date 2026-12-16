# Google Chronicle Case Events

**Topics** [Audit logs](../mkdocs/topics.md#audit-logs), [Case management](../mkdocs/topics.md#case-management)

Retrieve normalized events for a Chronicle case or one of its detections. Run `google_chronicle_case_events` on `text` attributes.

Converts selected event metadata and typed UDM observables into linked objects. Case evidence payloads and raw logs are excluded.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.caseEvents.get`, `chronicle.caseDetections.get`). The API host is derived from the location.

## Results

Supply a case ID or CASE_ID/DETECTION_ID as text. Both methods use v1alpha. Each event carries its own observation window or point timestamp.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1alpha cases.events.list](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.cases.events/list) · [v1alpha cases.detections.events.list](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.cases.detections.events/list)
