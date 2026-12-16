# Sophos Mobile Scan Results

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a managed mobile device and its Intercept X scan results by Sophos device UUID. Run `sophos_mobile` on `uuid` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Reads device details and the first page of up to 50 scan results. A device comment flags additional pages. Returns a device linked to av-signature objects.

Device `first_seen` and `last_seen` reflect creation in Sophos Mobile and last contact. Each detection uses its own `detectedAt` quarantine time for both fields. Missing dates stay unset.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/reference/mobile-v1/)
