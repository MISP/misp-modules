# Sophos Fusion Case

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management)

Retrieve a Sophos Fusion case and evidence references by case UUID. Run `sophos_case` on `uuid` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Reads case details and up to 50 references of each evidence type from Cases GraphQL. A case comment flags truncation. Returns an incident linked to edr-report objects with detection and event IDs.

Use the full case UUID. Case `first_seen` and `last_seen` reflect creation and closure. An open case has no closure date. Evidence references use the time they were added to the case for both bounds. Use their IDs to look up original telemetry.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/cases-graphql/)
