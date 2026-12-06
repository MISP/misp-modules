# Splunk Saved Search Dispatch

Use the [Splunk Saved Search Results setup](splunk_saved_search.md) for
the Splunk instance, credentials, saved search name and output field.
The authenticating identity needs permission to run the saved search.
Set `MISP_SPLUNK_SEARCH_ALLOW_DISPATCH=1` on the module server to enable
this expansion. Choose **Splunk Saved Search Dispatch** on a supported
attribute.

The
[Splunk REST API](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.1/search-endpoints/search-endpoint-descriptions)
runs the configured saved search as the authenticating user, with alert
actions disabled. Configure the lookback with `lookback_hours` (1–168,
default 24). The module waits up to 30 seconds for the returned job ID to
finish before reading its completed results. The saved search reads the
intended telemetry and exposes the observable in its result column.
The module matches the selected value to the result rows locally.

`max_rows` defaults to 250 (1–1000) and `max_results` defaults to 25
(1–100). The annotations retain explicit `first_seen` and `last_seen`
fields, or an event's `_time` if observation bounds are absent.
