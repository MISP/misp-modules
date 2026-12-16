# Sophos Fusion Detection

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a Sophos Fusion detection by ID. Run `sophos_detection` on `uuid`, `text` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Pass only a Sophos detection ID. Queries Detections GraphQL for the detection, its techniques and first and last contributing event IDs. Returns a report linked to available attack-pattern and edr-report objects.

The contributing events' `began_at` and `ended_at` set `first_seen` and `last_seen`. Detection metadata supplies a missing first observation. If neither bound is available, the detection creation time serves as a single observation when available. Event references carry only their own event times.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/detections-graphql/)
