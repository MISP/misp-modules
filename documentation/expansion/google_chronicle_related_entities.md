# Google Chronicle Related Entities

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Find entities associated with an indicator in Google SecOps. Run `google_chronicle_related_entities` on `hostname`, `domain`, `ip-src`, `ip-dst`, `email-src`, `email-dst`, `md5`, `sha1`, `sha256` attributes.

Converts related assets, domains, IPs, users and files into linked MISP objects with individual sighting dates.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.entities.findRelatedEntities`). The API host is derived from the location.

## Results

Looks back seven days. IPs represent assets. Google limits this method to 100 entities. An annotation flags additional matches. Related entities keep their own dates and never inherit the input window.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 findRelatedEntities](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/findRelatedEntities)
