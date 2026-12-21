# RIPE Atlas Collect

**Topics** [Certificates and keys](../mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

[RIPE Atlas](https://atlas.ripe.net) measures the Internet from thousands of probes around the world. Four expansion modules bring it to MISP:

- `atlas_ping`, `atlas_dns` and `atlas_tls` launch a one-off measurement towards an attribute and return a `ripe-atlas-measurement` object.
- `atlas_collect` runs on that object later, fetches the results and returns a `ripe-atlas-result` object.

This guide covers the whole workflow and the collector. The launcher guides cover what each measurement type does: [atlas_ping](atlas_ping.md), [atlas_dns](atlas_dns.md) and [atlas_tls](atlas_tls.md).

## Before you start

- **MISP 2.5.53 or later.** The modules describe each setting in Plugin settings, and older MISP versions do not pass setting values to modules that describe them. With an older MISP every run fails with "The RIPE Atlas API key is missing."
- **A RIPE Atlas API key**, created at atlas.ripe.net under *API keys*. `atlas_collect` needs the permission *Get results from a non-public measurement*. The launchers also need *Schedule a new measurement*.
- **Credits** for the launchers. Collecting spends none.
- **Object templates.** `ripe-atlas-measurement` and `ripe-atlas-result` are proposed to [misp-objects](https://github.com/MISP/misp-objects). Until PyMISP ships them, misp-modules uses the copies in `misp_modules/data/ripe-atlas/`. MISP itself also needs both templates to show and save the objects.

## Access and costs

The launchers spend the credits of the RIPE Atlas account that owns the API key, and the targets see traffic from that account's measurements. Every MISP user who can run enrichment modules can launch them.

- Limit each launcher to your organisation with `Plugin.Enrichment_atlas_<module>_restrict`.
- `max_credits` caps the estimated cost of one run, not the total: ten runs can spend ten times as much.
- Measurements are private unless `allow_public` is true. A public measurement shows its target and its description to anyone on RIPE Atlas.

## Workflow

1. Run a launcher on an attribute, such as `atlas_ping` on an `ip-dst`. It returns one `ripe-atlas-measurement` object per measurement created, which references the attribute with a `describes` relationship. Its `msm-id` attribute is tagged `ripe-atlas:status="launched"`.
2. Wait for the probes. A one-off measurement usually delivers its results within a few minutes.
3. Run `atlas_collect` on the `ripe-atlas-measurement` object. It returns a new `ripe-atlas-result` object that references the measurement with a `derived-from` relationship.

Enrichment modules cannot change existing objects, so the measurement object is never updated. Collecting again later adds another result object. A measurement created outside MISP can be collected too: create a `ripe-atlas-measurement` object with its `msm-id`, tag that attribute `ripe-atlas:status="imported"`, and run `atlas_collect` on it.

## Collection status

The `msm-id` of every result object carries one `ripe-atlas:status` tag:

- `collected`: the measurement has ended (Stopped, Forced to stop or Archived) with at least one result. It is also `collected` when RIPE Atlas has finished assigning probes and every scheduled probe has delivered a result. One-off measurements keep the Ongoing status for minutes after their last result.
- `partial`: the measurement may still deliver results. Collect it again later.
- `failed`: RIPE Atlas reports Failed or No suitable probes, or the measurement ended without results.

## What the result object holds

For every type: the status, the collection time, the probes scheduled, the results received, the probes that reached the target, the IP addresses the probes measured (`observed-ip`) and the raw results as a JSON attachment. `observed-ip` correlates with other events but is not marked as an IDS indicator, because it is often shared infrastructure such as a CDN.

- **Ping**: minimum, median and maximum round-trip times.
- **DNS**: the response codes and the Extended DNS Errors (RFC 8914) of the resolvers, with their text. A `dns-record` object holds every distinct record the probes got. `dns-anomaly` lists signs that a resolver may have altered the answer: non-public addresses in A or AAAA answers, resolvers that disagree on whether the name exists, and authoritative answers from well-known public resolvers. They are clues for the analyst, not verdicts.
- **TLS certificate** (RIPE Atlas type `sslcert`): the certificates the servers presented and why some probes got none, with how many probes each. An `x509` object describes each distinct certificate, without its chain. `tls-anomaly` flags probes that got different certificates. A CDN can also cause that.

Traceroute measurements are not supported.

## Settings

| Setting | |
| --- | --- |
| `api_key` | Required. RIPE Atlas API key with the permission to get results from a non-public measurement. |

## Errors and limits

- The module stops waiting for RIPE Atlas 3 seconds before the MISP timeout (`Plugin.Enrichment_timeout`), so that its answer still reaches MISP. If RIPE Atlas answers later than that, the run fails with a timeout error and can simply be run again.
- Missing or wrong API keys, unknown measurement ids and RIPE Atlas errors are returned as module errors.
- The module sends the measurement id and the API key to atlas.ripe.net, so `data-source` is `external`.

## Verification

`tests/test_atlas_collect.py` runs the collector against recorded RIPE Atlas results (`tests/fixtures/ripe_atlas/`) for ping, DNS and TLS certificate measurements, with a mocked API. No real network calls are made.
