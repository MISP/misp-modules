# Google Chronicle Entity

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Identity and OSINT](../mkdocs/topics.md#identity-and-osint), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Retrieve Google SecOps entity snapshots for a MISP indicator or entity ID. Run `google_chronicle_entity` on `hostname`, `domain`, `ip-src`, `ip-dst`, `email-src`, `email-dst`, `md5`, `sha1`, `sha256`, `text` attributes.

Maps device names, network indicators, hashes and account identifiers from entity snapshots. Each result references the input attribute.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.entities.summarize`, `chronicle.entities.get`). The API host is derived from the location.

## Results

Indicator lookups cover the last seven days. IP inputs identify assets. Supply a Chronicle entity ID as text for a direct lookup. Metric first and last sightings and typed domain, file, user and asset observations take precedence over administrative timestamps. Entity validity intervals are excluded.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 summarizeEntity](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/summarizeEntity) · [v1 entities.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.entities/get)
