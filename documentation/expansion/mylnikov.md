# Mylnikov Wi-Fi Geolocation

Query the open Mylnikov dataset for an existing Wi-Fi access point BSSID.

Run the `mylnikov` expansion on `mac-address` attributes. Sends one complete BSSID with data=open. Estimates can be stale or imprecise. An unlisted access point leaves the original attribute unchanged. Review sharing permissions for both the identifier and location.

Returns a geolocation estimate with an optional accuracy radius in kilometers. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://www.mylnikov.org/)
