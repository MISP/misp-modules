# Sophos Fusion Event

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents)

Retrieve a Sophos Fusion event by resource name. Run `sophos_event` on `text` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Pass only the event resource name from a case or detection, unchanged. Queries Events GraphQL for event details and related techniques. Returns an edr-report with optional process and attack-pattern objects.

Sensor `eventTime` supplies both `first_seen` and `last_seen`. The report includes the summary, which can contain sensitive command lines. Only hostname and process image are taken from normalized values. Raw payloads are excluded.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/events-graphql/)
