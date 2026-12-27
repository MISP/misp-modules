# whatoblock IP Intelligence

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Tag IP addresses with the verdict and reasons of the whatoblock IP Intelligence API.

Run the `whatoblock` expansion on an `ip-src`, `ip-dst`, `ip-src|port` or `ip-dst|port` attribute. The module sends the address to `https://api.whatoblock.com/v1/ip/<address>` with the API key in the `X-API-Key` header and answers in the simplified format. IPv4 and IPv6 addresses are accepted; anything else, ranges included, returns an error without a request. Redirects are not followed, so the key is only sent to that host.

## Requirements

* MISP 2.5.53 or later, or MISP 3.0. Tested with MISP 3.0.0 and misp-modules 3.1.7, and MISP 3.0.1 and misp-modules 3.1.9.
* Do not enable the module on MISP before 2.5.53: those versions cannot read its `api_key` setting definition, so the module gets no key, and on PHP 8 the Enrich attribute and Enrich event jobs can fail for every enrichment module.
* A whatoblock API key. API keys are on the profile page of a whatoblock.com account; a free account includes 25 lookups a day. Give MISP its own named key, so it can be deleted on its own.
* The `whatoblock` taxonomy enabled with all its tags (see Permissions).

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `api_key` | Required | The whatoblock API key. MISP stores it as a redacted setting: the settings page shows `*****` and the settings API does not return it. Enter a new key to change it. |
| `taxonomy_tags` | `false` | `true` or `false`. With `true` the module also adds `ioc:artifact-state="malicious"`, `false-positive:risk="high"`, and `rsit` and `tor` tags for what the address did, and takes them off again when a new answer no longer gives them (see Enriching again). Enable those taxonomies first. |

## Results

* The enriched attribute gets one `whatoblock:verdict` tag (`malicious`, `suspicious`, `known_service` or `not_seen`) and `whatoblock:reason` tags. A private, reserved or documentation address answers `not_seen` with `whatoblock:reason="not_globally_routable"`. A reason code the module does not know yet is left out of the tags.
* A `text` attribute holds the verdict and the reasons, with `valid_until` in its comment while it lies ahead, and a `link` attribute points to the evidence page when the answer has one. Both are left out for `not_seen`.
* `to_ids` is never changed: MISP ignores it in enrichment results.

## Enriching again

Enriching again lists every `whatoblock` tag the new answer does not give under `remove_tags`, so an address that went from malicious to suspicious does not keep both verdicts. In the Enrichment Results screen they show in the Tags to remove field; the Enrich event and Enrich attribute jobs apply them directly.

By default only `whatoblock` tags are taken off. With `taxonomy_tags` set to `true`, the 9 `ioc`, `rsit`, `tor` and `false-positive` tags the module sets are also taken off when the new answer does not give them. MISP does not record who added a tag, so such a tag also comes off when an analyst added it, on every attribute of the event with the same type and value. MISP logs each removal. Other tags of those taxonomies are never taken off. Keep `taxonomy_tags` off if analysts set these tags themselves.

MISP does not take back the text attributes of earlier runs. A new text attribute is added when the verdict or the reasons change, and the older ones stay next to the current tags. When only `valid_until` changed, MISP skips the text as a duplicate.

## Permissions

The users who run the enrichment need the tagger permission. MISP ignores `remove_tags` for a user without it and handles the row for the enriched attribute as a new attribute, so the tags do not reach the enriched attribute (the text and link attributes still arrive). With the `whatoblock` taxonomy enabled with all its tags, the tags exist in MISP and users with only the tagger permission can receive them; otherwise a new tag is created only for a user with the tag editor permission.

## Errors, timeouts and retries

A failed or refused lookup (wrong key, plan without API access, used up allowance, rate limit, service unavailable, redirect, malformed answer, answer larger than 1 MiB) returns an error and leaves the attribute unchanged. A `rate_limited` or `unavailable` answer, or a dropped connection, is tried once more, after `Retry-After` for an answer, only when the wait fits in the time MISP gives the module (`Plugin.Enrichment_whatoblock_execution_timeout` when set, otherwise `Plugin.Enrichment_timeout`, 10 seconds by default). Both tries carry the same `Idempotency-Key`, so the API counts the lookup once. `quota_exhausted` is never waited out, a server error without `Retry-After` (502, 504, a CDN error page) is not tried again, and neither is a lookup that ran out of time. The module answers within the MISP timeout less one second, also when name resolution, the connection or the answer is slow, so MISP shows `whatoblock API did not answer in time` instead of a bare timeout. The API answers within 18 seconds even when busy: if that error shows up often, raise `Plugin.Enrichment_whatoblock_execution_timeout` to 20.

After `401 unauthorized` the module sends no request with that key for 5 minutes, and after `429 quota_exhausted`, or a `429 rate_limited` that asks to wait more than 60 seconds, for as long as the API asks, at most 15 minutes; it answers with the earlier error instead. Repeated refused keys can block the client address for a while, and the Enrich event job asks once per attribute. A new key is used at once; a restart of misp-modules clears this.

Every address counts as one lookup, `not_seen` included, so the module is not offered as a hover module. Your plan also limits the addresses per hour, see the API documentation. When a large event passes that limit, lookups fail with `429 rate_limited` until the hour has room again: enrich the rest of the event later.

[API documentation](https://whatoblock.com/documentation/ip-lookup-api) · [Integration repository](https://github.com/Whatoblock-com/integrations/tree/main/misp)
