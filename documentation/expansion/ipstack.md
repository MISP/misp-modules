# IPstack Geolocation

**Topics** [Geolocation and mapping](../mkdocs/topics.md#geolocation-and-mapping)

Retrieve IPstack location data for one public IPv4 or IPv6 address.

Run the `ipstack` expansion on `ip-src`, `ip-dst` attributes. Configure `apikey` before use. Requires an IPstack plan with HTTPS access. Only public unicast addresses are submitted. The access key is a query parameter and may appear in HTTP debug or proxy logs. An IP location is an estimate.

Returns an estimated geolocation with available country, region, city, postal code and coordinate pair. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://docs.apilayer.com/ipstack/docs/quickstart-guide)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
