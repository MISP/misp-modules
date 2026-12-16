# Elastic Security Alert Status

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Automation and workflows](../mkdocs/topics.md#automation-and-workflows)

Configure `ELASTIC_SECURITY_URL` as the Kibana HTTPS origin, `ELASTIC_SECURITY_API_KEY` as the encoded Kibana API key and, optionally, `ELASTIC_SECURITY_SPACE_ID` on the module server. Give the API key permission to update detection alerts in the selected space.

Enter explicit comma-separated `alert_ids` and a `status` of `open`, `acknowledged`, `in-progress` or `closed`. A `closed` update accepts an optional `reason` identifier such as `false_positive`. The action checks that Kibana confirms every selected alert. A partial response can mean some alerts were changed. Check the alert state before retrying.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
