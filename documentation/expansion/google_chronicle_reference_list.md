# Google Chronicle Reference List

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Detection rules and queries](../mkdocs/topics.md#detection-rules-and-queries)

Check whether an indicator appears in a configured Chronicle reference list. Run `google_chronicle_reference_list` on `hostname`, `domain`, `ip-src`, `ip-dst`, `email-src`, `email-dst`, `md5`, `sha1`, `sha256`, `url` attributes.

Matches literal entries and IP ranges locally. The submitted indicator stays local and unrelated entries remain private.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.referenceLists.get`). The API host is derived from the location.

## Results

Set reference_list to one reference list ID. Plain text entries are normalized by MISP type. CIDR matching accepts IP attributes. Regular expression lists are unsupported. Membership alone provides no verdict or sighting dates.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 referenceLists.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.referenceLists/get)
