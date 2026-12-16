# Watcher Domain Response

**Topics** [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois)

Set `WATCHER_URL` to the HTTPS origin and configure `WATCHER_API_TOKEN` on the module server. Specify an exact `domain` and a `collection` of `legitimate` or `monitoring`. The action uses the MISP event UUID as the Watcher ticket ID. It changes only records carrying that ticket ID.

Use `upsert` to add or update an entry, and `remove` to remove it. For `upsert` and `transfer`, set `repurchased` to `true` or `false` for the legitimate collection, or set `legitimacy` to an integer from 2 through 6 for the monitoring collection.

For `transfer`, select the destination collection. The module confirms the destination exists before removing the source. If Watcher refuses simultaneous entries or a request fails, inspect both collections before retrying. After destination creation succeeds, the same request can finish the transfer without creating a duplicate.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
