# ZeroFox Alert Response

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Takedowns](../mkdocs/topics.md#takedowns)

Set `ZEROFOX_API_TOKEN` on the module server. The optional `ZEROFOX_URL` sets the HTTPS API origin and defaults to `https://api.zerofox.com`.

Give the action an explicit positive `alert_id` and an `operation` of `close` or `request_takedown`. The annotation records ZeroFox's acceptance of the operation. Track takedown completion in the provider console.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
