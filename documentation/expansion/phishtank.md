# PhishTank URL Lookup

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](../mkdocs/topics.md#email-and-phishing), [URLs and web archives](../mkdocs/topics.md#urls-and-web-archives)

Look up an HTTP or HTTPS URL against the [PhishTank checkurl API](https://phishtank.org/api_info.php).
The lookup sends the complete selected URL to PhishTank. Set the optional
`apikey` to an application key for the authenticated rate limit.

For local lookups, set `MISP_PHISHTANK_FEED` to a downloaded
[`online-valid.json` or `online-valid.json.gz` snapshot](https://phishtank.org/developer_info.php).
The snapshot replaces the live API when configured and accepts up to
64 MiB uncompressed. Keep the snapshot current using your normal feed
download workflow.

Each successful lookup returns an annotation. A listed URL also yields a
linked `phishing` object. The source submission date becomes `first_seen`.
A verification date becomes `last_seen` when the service confirms validity
or online status. Both dates are optional, and the original source attribute
is retained.
