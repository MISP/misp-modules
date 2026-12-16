# Splunk ES Notable Status

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Automation and workflows](../mkdocs/topics.md#automation-and-workflows)

Use this action to change the Incident Review status of explicitly
identified Splunk Enterprise Security notable events from a MISP workflow.
Use the Splunk management port, typically 8089. Set `MISP_SPLUNK_ES_URL`
to the HTTPS management origin and set either `MISP_SPLUNK_ES_TOKEN` or
both `MISP_SPLUNK_ES_USERNAME` and `MISP_SPLUNK_ES_PASSWORD`. The user
needs permission to edit notable events.

Configure `rule_uids` with up to 20 comma-separated Splunk ES ruleUIDs and
`status_id` with the status identifier from `reviewstatuses.conf`. The
optional `new_owner` uses a Splunk username. The default `dry_run` shows
the selected updates. With `dry_run` set to false, the action updates each
selected notable through the
[notable_update endpoint](https://help.splunk.com/en/splunk-enterprise-security-7/api-reference/7.3/notable-event-endpoints/notable-event-api-reference).

Each update includes an audit comment with the MISP event UUID. The
workflow result contains separate `updated` and `failed` lists and an
`annotation` for each confirmed update. The endpoint reports status
changes without providing observation windows.
