# Sophos SIEM Import

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents)

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with SIEM read access. This import discovers the regional API host through Who-am-I.

Select `alerts` (default) or `events` for `stream`. Set `minutes` from 1 to 1440 (default 60). No file is needed. The module follows cursors for up to three pages of 200 records. If more remain, choose a shorter interval. IDs are deduplicated within each run. Overlapping imports can repeat records.

Each record becomes an `edr-report` with links to available `av-signature`, `file` and `ip-port` objects. Objects and attributes use the event's `when` for both `first_seen` and `last_seen`, falling back to `created_at`. Missing dates remain unset. Attributes use `to_ids=false`. Review report text and internal identifiers before sharing.

[Sophos SIEM Integration API](https://developer.sophos.com/siem/)
