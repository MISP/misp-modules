# Shodan Lookup

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

The module queries existing records from the [Shodan API](https://developer.shodan.io/api).
Set `apikey` to a Shodan API key with access to the selected endpoint.

| Mode | Input | Result |
| --- | --- | --- |
| `host` | IP | Existing host enrichment and certificate context. Default for IPs. |
| `host_history` | IP | One `ip-port` per historical service observation. |
| `dns` | Domain or hostname | DNS records. Default for names. |
| `dns_history` | Domain or hostname | Historical DNS records. |
| `dns_resolve` | Domain or hostname | Forward `domain-ip` relation. |
| `dns_reverse` | IP | Reverse `domain-ip` relations. |

Set `page` (1–100, default 1) to select one domain-information page.
`max_results` limits mapped pivot records (1–100, default 25). Domain
information requests can consume query credits, depending on the plan.

Historical services use each banner's observation timestamp. DNS records
use the source-reported observation bounds. Forward and reverse DNS responses
do not include observation dates. This module does not submit Shodan scans.

Run `pytest tests/test_shodan_observation_dates.py tests/test_shodan_passive_pivots.py`
for the host and DNS regression tests.
