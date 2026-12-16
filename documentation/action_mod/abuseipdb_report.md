# AbuseIPDB IP Report

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Indicator sharing](../mkdocs/topics.md#indicator-sharing)

Configure `ABUSEIPDB_API_KEY` on the module server. Provide an exact public IP and comma-separated `categories` from 1 through 23. An optional `comment` allows up to 1024 characters. The action sends only these explicitly provided details and returns the provider's abuse confidence score.

AbuseIPDB reports are public. Review the IP, categories and comment before enabling submission and keep identifiable or restricted information out of the comment.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
