# OpenCorporates Company Search

Find candidate company registrations for an organization name.

Run the `opencorporates` expansion on `target-org`, `whois-registrant-org` attributes. Configure `api_token` before use. Queries OpenCorporates once with the organization name. Treat search results as candidates requiring review. No officer or contact data is imported. The API token travels in the query string so HTTP debug logs may contain it.

Returns a linked annotation listing up to five company names, jurisdictions, registration numbers and current statuses. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://api.opencorporates.com/documentation/API-Reference)
