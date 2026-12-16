# WiGLE Wi-Fi Geolocation

**Topics** [Geolocation and mapping](../mkdocs/topics.md#geolocation-and-mapping)

Set `api_name` and `api_token` to the API Name and API Token from your
[WiGLE account](https://wigle.net/account). Enable the `wigle` expansion
and run it on a `mac-address` attribute representing a Wi-Fi access point,
such as the `bssid` attribute of a `wifi-connection` object.

Each expansion sends the complete BSSID to the
[WiGLE network search API](https://api.wigle.net/swagger#/) over HTTPS.
Use this only for identifiers you can share with WiGLE. Lookups count
toward your account's quota. The module accepts six hexadecimal octets
with colons, hyphens or no separators. It does not search by network name
or address prefix.

An exact match adds a `geolocation` object linked to the source attribute
by a `locates` reference. The object can contain a latitude and longitude
pair, city, region and country. WiGLE's first and last network observations
populate `first_seen` and `last_seen` when available. The location is an
estimate and may be outdated, especially for mobile access points.
Review it before sharing the event.

An empty search or a match without usable location data returns the
original attribute and a linked `annotation` explaining the outcome.
Authentication failures, quota limits and unexpected responses return a module error.

Both object types use WiGLE's observation dates when available. A single
valid provider date stays a partial window. If neither is available, the
object inherits any observation dates from the original attribute. Missing
dates stay unset.
