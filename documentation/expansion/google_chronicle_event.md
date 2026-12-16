# Google Chronicle Event

**Topics** [Audit logs](../mkdocs/topics.md#audit-logs), [Digital forensics](../mkdocs/topics.md#digital-forensics)

Retrieve a single Chronicle UDM event by event ID. Run `google_chronicle_event` on `text` attributes.

Returns selected event metadata, devices and observables. An optional enriched lookup records the names of enrichment sources without exporting raw field contents.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.events.get`, `chronicle.events.fetchEnrichedEvent`). The API host is derived from the location.

## Results

Supply the raw Base64 event ID as text. Prefix the ID with enriched/ to use fetchEnrichedEvent. The module URL-encodes the ID. Event time supplies point observations. Ingestion time is excluded.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 events.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.events/get) · [v1 events.fetchEnrichedEvent](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.events/fetchEnrichedEvent)
