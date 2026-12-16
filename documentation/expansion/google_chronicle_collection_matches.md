# Google Chronicle Collection IOC Matches

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Check how many IOC matches Chronicle reports for a GTI threat collection. Run `google_chronicle_collection_matches` on `text` attributes.

Returns an exact collection match and preserves explicit zero counts.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.threatCollections.fetchIocMatchMetadata`). The API host is derived from the location.

## Results

Use the GTI ID, for example campaign--604aff2a-754f-5b8d-8d37-c00711ffab43. A missing record leaves the count unknown. Aggregate counts alone do not set observation dates.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 threatCollections.fetchIocMatchMetadata](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/fetchIocMatchMetadata)
