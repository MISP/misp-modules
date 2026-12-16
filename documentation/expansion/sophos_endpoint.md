# Sophos Endpoint

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up managed computers and servers in a Sophos tenant. Run `sophos_endpoint` on `hostname`, `ip-src`, `ip-dst`, `mac-address`, `uuid` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Matches a hostname, IP address, MAC address or endpoint UUID. Hostname substring matches are filtered locally. Returns device objects with OS, health and network addresses.

The device template accepts a single MAC address. The queried MAC takes priority, otherwise the first EUI-48 address is used. `lastSeenAt` supplies `last_seen`. The API has no first contact field, so `first_seen` stays unset. Queries stop with an error after three pages of 25 candidates if more remain.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/reference/endpoint-v1/)
