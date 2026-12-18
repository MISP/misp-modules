# RIPE Atlas Ping

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Launch a one-off ping measurement on [RIPE Atlas](https://atlas.ripe.net) towards an address or a name, to see how the target answers from several places. The results are collected later by `atlas_collect`. See the [RIPE Atlas Collect guide](atlas_collect.md) for the setup and the whole workflow.

**Running this module sends traffic from RIPE Atlas probes to the target, which can see it, and spends credits.** It never runs on hover.

## Input

`ip-src`, `ip-dst`, `hostname`, `domain` and `domain|ip`.

- An IP address is measured in its own family.
- A name is resolved by each probe and measured over IPv4 and IPv6. That creates two measurements, and therefore two objects.
- For `domain|ip` the address is measured, and the attribute is rejected if that part is not an IP address. Run the module on the domain to see where the name resolves from each probe.
- Non-public addresses, such as private, loopback or documentation ranges, are rejected before anything is launched.

## Output

One `ripe-atlas-measurement` object per measurement, with its `msm-id` tagged `ripe-atlas:status="launched"`, referencing the attribute.

## Settings

Every setting is described in *Plugin settings > Enrichment*. Only `api_key` and `opsec_ack` are required. Any user who can run enrichment modules can launch measurements with the account of the API key: limit the module to your organisation with its `restrict` setting, and see [Access and costs](atlas_collect.md#access-and-costs).

- `api_key`: RIPE Atlas API key with the permissions to schedule a new measurement and to get results from a non-public measurement.
- `opsec_ack`: must be exactly `I understand that the target will see traffic from RIPE Atlas probes`.
- `probes_requested` (default 5), `probe_source_type` (default `area`) and `probe_source_value` (default `WW`, the whole world).
- `max_credits` (default 100): the module estimates the worst case, 6 credits per probe and measurement, and refuses to launch above it.
- `allow_public` (default false): measurements are private unless this is true. A private measurement can be made public later, never the other way round.

## Verification

`tests/test_atlas_ping.py` checks the payloads sent to RIPE Atlas, the settings and the returned objects, with a mocked API.
