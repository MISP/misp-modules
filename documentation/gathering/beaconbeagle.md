# BeaconBeagle gathering

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure), [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns)

Collect the public [BeaconBeagle API](https://beaconbeagle.com/api/) into a
standard MISP feed ZIP using gathering contract version 2. No API key is needed.

For a smaller preview, set `last_days` to `7` in the feed's gathering parameters.
This includes today and the previous six UTC calendar days. The window moves
with each run and applies to both the preview and the feed that MISP imports.
Set `last_days` to `1` for today only.

To request the same seven-day feed through the API, submit this to `POST /query`.

```json
{
  "module": "beaconbeagle_gathering",
  "operation": "prepare",
  "parameters": {
    "dataset": "all",
    "last_days": 7,
    "page_size": 100,
    "max_events": 0
  },
  "config": {}
}
```

Poll `GET /gathering/jobs/<job_id>`, download
`GET /gathering/jobs/<job_id>/feed.zip` when ready, and release the job with
`DELETE /gathering/jobs/<job_id>`. The archive contains `manifest.json` and
`<event-uuid>.json` files. See the [gathering guide](../mkdocs/gathering-guide.md)
for storage, cancellation, revisions and retention settings.

Every generated event carries the local origin tags
`misp-gathering:module="beaconbeagle_gathering"` and
`misp-gathering:source="beaconbeagle.com"`, also present in the manifest. These
apply to configurations, beacons and C2 records. See
[local origin tags](../mkdocs/gathering-guide.md#local-origin-tags) for import and
synchronisation behavior.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `dataset` | `all` | `configs`, `beacons`, `c2`, or all three |
| `last_days` | `0` | Number of UTC calendar days including today. Omit or set to zero to disable. |
| `date_from` | unbounded | Inclusive UTC date of a record's latest observation |
| `date_to` | unbounded | Exclusive UTC date of a record's latest observation |
| `page_size` | 100 | Listing request size, 1–500 |
| `max_events` | 0 | Event budget; 0 is unlimited. Exceeding a positive budget fails the job. |

Use either a positive `last_days` value or fixed dates (`date_from`, `date_to`).
The module selects complete records by their latest observation and then
applies `max_events`. Older observations in a matching record remain intact.

With `last_days` enabled, the module checks `lasttime` on each listing from
`/configs/latest`, `/beacons` and `/c2` before requesting details. It skips
out-of-window entries but still reads every page because a later entry for
the same configuration hash can describe a more recent observation.
If the listing timestamp is missing or unreliable, the module fetches the
details. It fetches each selected record once and checks the full record's
latest observation before including it in the feed.

Each configuration, beacon IP and C2 key has its own stable event identity.
An `annotation` object holds the source API link and complete canonical JSON
attachment. `malware-config` objects include the configured HTTP user agent
when available. `ip-port` objects represent beacon and C2 addresses, including
hostnames, with available ports, protocols and observation times. `url` and
`asn` objects hold C2 URLs and available ASN context. C2 ASN objects include
`ip_enrichment[IP].ASN.number`, deduplicating ASNs repeated across addresses or
top-level metadata.
Configuration settings retain instruction order. If a host slot in
`SETTING_DOMAINS` contains a path or another invalid host, the module keeps it
in the configuration and source attachment and skips it when building
`ip-port` objects. The same rule applies to C2 addresses from `Host`, the
fallback record key and `IPs`. The event retains the full source attachment
even when none of these values is a valid host. Valid addresses still produce
objects with their available endpoint details.

The module checks each entry in the C2 `URLs` list independently. It creates
`url` objects for HTTP and HTTPS URLs with valid hosts and ports. Malformed
entries and other schemes remain in the source attachment, even if the list
contains no usable URLs.

Unknown fields, watermarks, architecture, current/historical status, country,
enrichment and embedded configuration references remain in the source attachment.
Configuration hashes identify decoded configurations and are never emitted as
malware sample SHA-256 attributes. Observed endpoints use available first/last
seen times; configured C2 names have no invented observation time.

All generated attributes have `to_ids=false` for analyst review. The source can
include legitimate testing infrastructure. Distribution defaults to organisation
only. The feed uses stable UUIDs and the latest upstream observation time for its
MISP revision. A repeat collection on another module instance generates the
same records. MISP updates an existing event when that observation time
advances. A record without observation times uses the Unix epoch.

Requests use TLS verification, finite timeouts, no redirects, cancellation checks
and a 16 MiB response budget. HTTP errors (including rate limits), invalid records
and incomplete pagination fail generation; the framework exposes no partial ZIP.
BeaconBeagle's API has no snapshot cursor, so concurrent upstream changes can
shift offset pages; the feed represents a best-effort live collection.
