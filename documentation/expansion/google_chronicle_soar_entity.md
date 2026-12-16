# Google Chronicle SOAR Entity

**Topics** [Case management](../mkdocs/topics.md#case-management), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Look up one Google SecOps SOAR unique entity by ID. Run `google_chronicle_soar_entity` on `text` attributes.

Returns the entity identifier, type, network, operating system, threat source and classification flags. Custom properties and access scopes are excluded.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.uniqueEntities.get`). The API host is derived from the location.

## Results

Use the SOAR unique entity ID. This is separate from the SIEM entity ID. Suspicious and internal asset flags preserve explicit false values. Missing observation dates remain unset.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 uniqueEntities.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.uniqueEntities/get)
