# Google Chronicle Email

**Topics** [Audit logs](../mkdocs/topics.md#audit-logs), [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Find Chronicle email observations by sender, recipient or Message-ID. Run `google_chronicle_email` on `email-src`, `email-dst`, `email-message-id` attributes.

Extracts sender, direct recipients, message ID and subject lines from matching UDM events. Blind recipients, headers and body content are excluded.

## Configuration

Set `project`, `location` and `instance` to the Google Cloud project ID or number, SecOps location (for example `us` or `eu`) and instance ID. Use a short-lived OAuth `access_token` with the cloud-platform scope, without the Bearer prefix. Refresh supplied tokens before expiry.

For automatic authentication, install `google-auth` in the module service, configure [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) and set `GOOGLE_CHRONICLE_ADC_INSTANCE` to `projects/PROJECT/locations/LOCATION/instances/INSTANCE` in the service environment. Leave `access_token` empty. Enable this only for trusted callers authorized to use that service identity.

Grant the permissions for the methods you use (`chronicle.events.udmSearch`). The API host is derived from the location.

## Results

Looks back seven days and returns up to 50 events. Address comparisons ignore case and Message-ID comparisons are exact. Each event supplies its own observation time. Review subjects and addresses before sharing.

Observation dates are stored in UTC as native `first_seen` and `last_seen` fields on objects and attributes. Missing bounds remain unset. Derived attributes use `to_ids=false`. Review tenant data before sharing.

Empty results return an annotation. The client limits paginated lookups to five pages per list and output to 300 objects, with an annotation for truncated data. A request exceeding 12 calls fails without returning a partial result.

[v1 udmSearch](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch)
