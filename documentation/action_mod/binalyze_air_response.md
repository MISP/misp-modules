# Binalyze AIR Endpoint Response

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Select one MISP event and supply the exact AIR `asset_id`. The `operation`
parameter accepts `isolate`, `release`, or `collect_event_logs`. The default
`dry_run=true` previews locally. Set it to `false` to submit the task.

Configure `BINALYZE_AIR_URL` as the console's HTTPS origin,
`BINALYZE_AIR_API_TOKEN` as a scoped API token, and
`BINALYZE_AIR_ORGANIZATION_ID` as the numeric organization ID on the module
server. The asset filter contains one ID and an assertion that caps the number
of matches at one.
[Asset filter assertions](https://kb.binalyze.ai/air/features/api/assertions-field-required-for-filter-based-api-endpoints.html)

For `collect_event_logs`, configure `BINALYZE_AIR_CASE_ID` on the module
server. The action uses AIR's built-in `event-logs` profile and the asset
policy's storage destination. It requests up to 2,000 log records with
automated analysis disabled. The workflow receives a task ID for tracking
in AIR.

The returned annotation links to the MISP event. Its `first_seen` and
`last_seen` record when AIR acknowledged the task. The workflow status
`requested` indicates task receipt. Check the task in AIR for completion.
[Binalyze AIR API](https://docs.binalyze.com/)
