# Splunk Saved Search Results

**Topics** [Detection rules and queries](../mkdocs/topics.md#detection-rules-and-queries)

Set `MISP_SPLUNK_ES_URL` to the HTTPS Splunk management origin and set
`MISP_SPLUNK_ES_TOKEN` or both `MISP_SPLUNK_ES_USERNAME` and
`MISP_SPLUNK_ES_PASSWORD`. Grant the account read access to the chosen saved
search and its results. Set `MISP_SPLUNK_SEARCH_NAME` to the saved search
name. The optional module server settings `MISP_SPLUNK_SEARCH_OWNER` and
`MISP_SPLUNK_SEARCH_APP` default to `nobody` and `search`.

The module checks the latest completed job in up to 20 available history
entries using the [Splunk REST API](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.1/search-endpoints/search-endpoint-descriptions).
The saved search should produce a column named `observable` or the column
configured with `MISP_SPLUNK_SEARCH_FIELD`. The module matches and
normalizes values locally. Lookup configuration chooses the maximum rows
read (`max_rows`, default 250, maximum 1000) and returned matches
(`max_results`, default 25, maximum 100).

Each matched row produces a linked MISP annotation. Preserve explicit
`first_seen` and `last_seen` data, with `_time` as a single observed event
when both are absent. Completion and dispatch dates are used only to
identify the most recent report. Splunk schedules and runs the saved
search in its normal workflow.
