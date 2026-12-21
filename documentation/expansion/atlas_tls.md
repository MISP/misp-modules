# RIPE Atlas TLS certificate

**Topics** [Certificates and keys](../mkdocs/topics.md#certificates-and-keys), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Launch a one-off TLS certificate measurement (RIPE Atlas type `sslcert`) on [RIPE Atlas](https://atlas.ripe.net), to see which certificate a site presents to probes in several places. The results are collected later by `atlas_collect`, which describes each certificate in an `x509` object. See the [RIPE Atlas Collect guide](atlas_collect.md) for the setup and the whole workflow.

**Running this module sends traffic from RIPE Atlas probes to the target, which can see it, and spends credits.** It never runs on hover.

## Input

`ip-src`, `ip-dst`, `hostname`, `domain` and `domain|ip`.

- A name is resolved by each probe, sent as SNI and measured over IPv4 and IPv6, which creates two measurements.
- A `domain|ip` attribute asks that address for that site, even if the name no longer points there. It is rejected if the address part is not an IP address.
- An IP address alone is asked without SNI and returns the default certificate of the server.
- Non-public addresses are rejected before anything is launched.

The TLS client of the probes supports up to TLS 1.2, so a server that only accepts TLS 1.3 fails the handshake. That does not prove the site is down or blocked.

## Output

One `ripe-atlas-measurement` object per measurement, with its `msm-id` tagged `ripe-atlas:status="launched"`, its `port` and the name sent as `sni`, referencing the attribute.

## Settings

Every setting is described in *Plugin settings > Enrichment*. Only `api_key` and `opsec_ack` are required. Any user who can run enrichment modules can launch measurements with the account of the API key: limit the module to your organisation with its `restrict` setting, and see [Access and costs](atlas_collect.md#access-and-costs).

- `api_key`: RIPE Atlas API key with the permissions to schedule a new measurement and to get results from a non-public measurement.
- `opsec_ack`: must be exactly `I understand that the target will see traffic from RIPE Atlas probes`.
- `port` (default 443).
- `probes_requested` (default 5), `probe_source_type` (default `area`) and `probe_source_value` (default `WW`, the whole world).
- `max_credits` (default 200): the module estimates the worst case, 20 credits per probe and measurement, and refuses to launch above it.
- `allow_public` (default false): measurements are private unless this is true.

## Verification

`tests/test_atlas_tls.py` checks the payloads sent to RIPE Atlas, the settings and the returned objects, with a mocked API.
