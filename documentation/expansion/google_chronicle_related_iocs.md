# Google Chronicle Related IOCs

**Topics** [Indicator sharing](../mkdocs/topics.md#indicator-sharing), [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns)

Retrieve indicators associated with a threat actor, malware family, campaign or report. Run `google_chronicle_related_iocs` on `text` attributes.

Uses named association and threat collection resources to retrieve typed IP, domain, URL and file hash indicators.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.iocs.fetchRelated`). The API host is derived from the location.

## Results

Use iocAssociations/ID or threatCollections/ID as text. Each indicator type is queried separately, with up to 40 records per type. An annotation flags additional pages. Dates describe provider observations.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 iocs.fetchRelated](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/fetchRelated)
