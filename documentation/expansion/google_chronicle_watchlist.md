# Google Chronicle Watchlist Membership

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Check whether an indicator matches a member of a Chronicle watchlist. Run `google_chronicle_watchlist` on `hostname`, `domain`, `ip-src`, `ip-dst`, `email-src`, `email-dst`, `md5`, `sha1`, `sha256` attributes.

Compares typed entity values locally and returns only matching membership annotations. Unrelated watchlist records and user properties remain private.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.entities.list`). The API host is derived from the location.

## Results

Set watchlist to a watchlist ID. The v1alpha method reads up to five pages of 40 entities. An incomplete result cannot exclude membership. Membership is separate from maliciousness. Observation dates come from the matching entity.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1alpha watchlists.listEntities](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.watchlists/listEntities)
