# FireHOL Blocklist Check

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation)

Set `MISP_FIREHOL_LISTS` on the module server to an absolute directory of
locally maintained [FireHOL](https://github.com/firehol/blocklist-ipsets)
`.ipset` and `.netset` snapshots. The lookup does not fetch or update lists.

An `ip-src` or `ip-dst` lookup returns a linked annotation for each matching
snapshot. The annotation preserves the most specific matched network, list
name and available source metadata. `max_age_days` defaults to 365. Set it
to 0 to include dated snapshots of any age.

`first_seen` and `last_seen` both represent the reported snapshot date when
it is available. These dates describe membership in that snapshot, not the
first and last time the IP exhibited abusive activity. New attributes use
`to_ids=false`.

Run `pytest tests/test_firehol_blocklists.py` for local snapshot fixtures.
