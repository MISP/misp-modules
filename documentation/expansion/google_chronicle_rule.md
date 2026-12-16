# Google Chronicle Detection Rule

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Detection rules and queries](../mkdocs/topics.md#detection-rules-and-queries)

Retrieve metadata about a Chronicle detection rule or Google curated rule. Run `google_chronicle_rule` on `text` attributes.

Returns the display name, type, severity and revision or precision. Requests the basic view for custom rules and excludes source code.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.rules.get`, `chronicle.curatedRules.get`). The API host is derived from the location.

## Results

Supply a rule ID as text for the stable v1 method or curatedRules/ID for the v1alpha method. If the basic view omits revisionId, a second request retrieves only revision metadata. Revision dates describe edits and are excluded from sighting dates.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 rules.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.rules/get) · [v1alpha curatedRules.get](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.curatedRules/get)
