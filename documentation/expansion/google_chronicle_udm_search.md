# Google Chronicle UDM Search

**Topics** [Audit logs](../mkdocs/topics.md#audit-logs), [Network traffic](../mkdocs/topics.md#network-traffic), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Find normalized Google SecOps events for a MISP indicator. Run `google_chronicle_udm_search` on `hostname`, `domain`, `ip-src`, `ip-dst`, `email-src`, `email-dst`, `md5`, `sha1`, `sha256`, `url` attributes.

Builds a fixed UDM equality query from the input type and value. Each event links to selected observables grouped by event role. Raw logs and command lines are excluded.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.events.udmSearch`). The API host is derived from the location.

## Results

The search covers seven days and returns up to 50 events. Email inputs match the corresponding sender or recipient field. Other indicators use principal, source and target fields. URL searches send the complete URL to SecOps. Event time supplies a point observation when explicit bounds are absent.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 udmSearch](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch)
