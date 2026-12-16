# Mylnikov Wi-Fi Geolocation

**Topics** [Geolocation and mapping](../mkdocs/topics.md#geolocation-and-mapping)

Query the open Mylnikov dataset for an existing Wi-Fi access point BSSID.

Run the `mylnikov` expansion on `mac-address` attributes. Sends one complete BSSID with data=open. Estimates can be stale or imprecise. An unlisted access point returns an annotation. Review sharing permissions for both the identifier and location.

Returns a geolocation estimate with an optional accuracy radius in kilometers. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://www.mylnikov.org/)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset. The provider’s time field is undocumented and is not used as a sighting.
