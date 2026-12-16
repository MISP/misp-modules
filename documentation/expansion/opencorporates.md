# OpenCorporates Company Search

**Topics** [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Find candidate company registrations for an organization name.

Run the `opencorporates` expansion on `target-org`, `whois-registrant-org` attributes. Configure `api_token` before use. Queries OpenCorporates once with the organization name. Treat search results as candidates requiring review. No officer or contact data is imported. The API token travels in the query string so HTTP debug logs may contain it.

Returns a linked annotation listing up to five company names, jurisdictions, registration numbers and current statuses. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://api.opencorporates.com/documentation/API-Reference)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
