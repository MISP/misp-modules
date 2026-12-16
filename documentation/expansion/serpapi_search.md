# SerpApi Threat References

**Topics** [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Find public references for a supplied malware, campaign or threat actor name.

Run the `serpapi_search` expansion on `malware-type`, `threat-actor`, `campaign-name` attributes. Configure `apikey` before use. Submits a single quoted public name to Google Search via SerpApi. Never submit confidential event data. Neither search snippets nor remote pages are fetched separately. The API key is sent in the query string and may appear in HTTP debug logs.

Returns an annotation with up to five candidate titles and reference links for analyst review. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://serpapi.com/search-api)

A successful search with no organic results returns a linked `annotation` explaining the outcome.
This includes SerpApi's [documented empty Google response](https://serpapi.com/api-status-and-error-codes),
which reports `Success` and places the no-results message in the `error` field.
Other errors, incomplete searches and malformed results remain module errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
