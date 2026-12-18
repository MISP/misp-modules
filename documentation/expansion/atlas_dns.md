# RIPE Atlas DNS

**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Launch one-off DNS measurements on [RIPE Atlas](https://atlas.ripe.net) for a name, asked to the resolver each probe uses. It shows what the name resolves to from several places, and whether some resolvers block or filter it. The results are collected later by `atlas_collect`. See the [RIPE Atlas Collect guide](atlas_collect.md) for the setup and the whole workflow.

**Running this module spends credits, and the resolvers of the probes query the name.** It never runs on hover.

## Input

`hostname`, `domain` and `domain|ip`. For `domain|ip` the domain is queried. IP addresses are rejected: a DNS measurement needs a name.

## Output

One `ripe-atlas-measurement` object per query type, with its `msm-id` tagged `ripe-atlas:status="launched"` and its `query-type`, referencing the attribute.

The probes ask their own resolvers, with recursion and EDNS, so that resolvers can report Extended DNS Errors such as Blocked or Filtered. `atlas_collect` counts them.

## Settings

Every setting is described in *Plugin settings > Enrichment*. Only `api_key` and `opsec_ack` are required. Any user who can run enrichment modules can launch measurements with the account of the API key: limit the module to your organisation with its `restrict` setting, and see [Access and costs](atlas_collect.md#access-and-costs).

- `api_key`: RIPE Atlas API key with the permissions to schedule a new measurement and to get results from a non-public measurement.
- `opsec_ack`: must be exactly `I understand that the target will see traffic from RIPE Atlas probes`.
- `query_types` (default `A,AAAA`): one measurement per type, among A, AAAA, CNAME, MX, NS, PTR, SOA, SRV and TXT.
- `probes_requested` (default 5), `probe_source_type` (default `area`) and `probe_source_value` (default `WW`, the whole world).
- `max_credits` (default 200): the module estimates the worst case, 20 credits per probe and measurement, and refuses to launch above it.
- `allow_public` (default false): measurements are private unless this is true.

## Verification

`tests/test_atlas_dns.py` checks the payloads sent to RIPE Atlas, the settings and the returned objects, with a mocked API.
