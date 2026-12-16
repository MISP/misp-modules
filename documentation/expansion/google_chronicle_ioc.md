# Google Chronicle IOC Intelligence

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Look up Chronicle threat intelligence for a domain, IP, file hash or IOC ID. Run `google_chronicle_ioc` on `domain`, `ip-src`, `ip-dst`, `md5`, `sha1`, `sha256`, `text` attributes.

Returns matching indicator objects and linked provider reports with priority, confidence, verdict counts and GTI scores.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.iocs.findIocs`, `chronicle.iocs.get`). The API host is derived from the location.

## Results

The exact indicator lookup uses a read-only POST to iocs:find. Text selects an IOC ID directly. Provider discovery time supplies first_seen when explicit observations are absent. Ingestion and modification timestamps are excluded. Use IOC Sightings for observations within your organization.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 iocs.find](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/find) · [v1 iocs.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.iocs/get)
