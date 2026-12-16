# Google Chronicle Threat Collections

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Find campaigns and intelligence reports related to an indicator or threat association. Run `google_chronicle_collections` on `domain`, `ip-src`, `ip-dst`, `md5`, `sha1`, `sha256`, `text` attributes.

Maps collection names, IDs, types and executive summaries without importing full report content.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.iocs.findIocs`, `chronicle.threatCollections.fetchRelated`, `chronicle.threatCollections.get`). The API host is derived from the location.

## Results

Supply an IOC ID, iocAssociations/ID or a supported indicator to look up related collections. Use threatCollections/ID to retrieve a single collection. Creation and edit dates are excluded from observation windows.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 iocs.find](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find) · [v1 threatCollections.fetchRelated](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/fetchRelated) · [v1 threatCollections.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.threatCollections/get)
