# WhoisXML API Registration

Retrieve domain registration dates and registrar information from WhoisXML API.

Run the `whoisxmlapi` expansion on `domain` attributes. Configure `apikey` before use. Sends one normalized domain and the API key in an HTTPS POST body. Uses the registry record as a fallback for missing fields. Omits contact details and raw WHOIS text. The lookup consumes provider credits.

Returns a whois object for the matching domain with any available registration, update and expiry dates and registrar. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://whois.whoisxmlapi.com/documentation/making-requests)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset. Registration, modification and expiry dates stay in their own WHOIS fields.
