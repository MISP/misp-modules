# Web of Trust Reputation

Retrieve a domain safety assessment from the Web of Trust v3 API.

Run the `mywot` expansion on `domain`, `hostname` attributes. Configure `user_id` and `apikey` before use. Sends a single normalized name. The WOT user ID and API key are sent in request headers. Treat UNKNOWN as inconclusive. No URL paths or page content are sent.

Returns an annotation containing the safety status, available reputation score, confidence and category labels. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://support.mywot.com/hc/en-us/articles/360024398673-3-Using-the-API)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
