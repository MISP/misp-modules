# DuckDuckGo Instant Answer

**Topics** [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Retrieve a short public reference for a threat, campaign or organization name.

Run the `duckduckgo_instant` expansion on `malware-type`, `threat-actor`, `campaign-name`, `target-org` attributes. Requests the Instant Answer JSON abstract for a single name. Unlike duckduckgo_search, this uses no search library and returns no web result list. Only use public names. Results may describe namesakes. Empty answers return an annotation.

Returns a linked annotation with an abstract and source URL when available. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://duckduckgo.com/api)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
