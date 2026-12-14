# Hacker News Item

Resolve a Hacker News discussion link to its public story metadata.

Run the `hackernews_item` expansion on `url`, `link` attributes. Only the numeric ID of a news.ycombinator.com/item link is sent to the official API. No linked page is downloaded. Missing, dead and deleted items produce no new objects.

Returns a linked annotation with the item type, title, supplied publication date and external story URL when available. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://github.com/HackerNews/API)
