# Tor Project Exit Observations

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Expand `ip-src` or `ip-dst` using the [Tor Project exit-address feed](https://check.torproject.org/exit-addresses).
Each matching relay fingerprint produces an existing `tor-node` object linked
to the input. All new attributes have `to_ids=false`.

The earliest and latest matching `ExitAddress` entries in the current snapshot
populate native `first_seen` and `last_seen` in UTC. Descriptor publication is
separate. A match provides evidence of exit use at the reported time. An absent
address returns the original attribute. The feed covers a rolling observation
window.

The expansion fetches the same public HTTPS resource for every lookup. No
credentials are required. Run `pytest tests/test_tor_project.py` for mocked
feed tests.
