# Hacker News Item

Resolve a Hacker News discussion link to its public story metadata.

Run the `hackernews_item` expansion on `url`, `link` attributes. Only the numeric ID of a news.ycombinator.com/item link is sent to the official API. No linked page is downloaded. Unavailable items return an annotation.

Returns a linked annotation with the item type, title, supplied publication date and external story URL when available. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://github.com/HackerNews/API)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset. The publication time stays in the creation-date field.
