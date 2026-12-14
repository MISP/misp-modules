# SerpApi Threat References

Find public references for a supplied malware, campaign or threat actor name.

Run the `serpapi_search` expansion on `malware-type`, `threat-actor`, `campaign-name` attributes. Configure `apikey` before use. Submits a single quoted public name to Google Search via SerpApi. Never submit confidential event data. Neither search snippets nor remote pages are fetched separately. The API key is sent in the query string and may appear in HTTP debug logs.

Returns an annotation with up to five candidate titles and reference links for analyst review. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://serpapi.com/search-api)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
