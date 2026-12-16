# Sophos Central Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents)

Retrieve a Sophos Common API alert by its UUID. Run `sophos_alert` on `uuid` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Reads one alert and its associated agent and user when available. Returns an edr-report and an optional user-account object.

Use the Sophos Central alert ID as the attribute value. The alert's `raisedAt` supplies both `first_seen` and `last_seen` for this single observation. Missing dates stay unset.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/reference/common-v1/)
