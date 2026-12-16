# Symantec Threat Intel Process Chain

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve ranked process lineages from Symantec telemetry for a SHA-256 hash. Run `symantec_process_chain` on `sha256` attributes.

## Configuration

Set `region` to the gateway for your account. Use `us`, `eu` or `in` for Symantec Endpoint Security and `cbx-us` or `cbx-eu` for CBX.

Use an OAuth client with Threat Intel read access. Set `oauth_credentials` to the console's OAuth Credentials value, including the optional `Basic ` prefix. The module requests a short-lived access token for each lookup. A configured `token` takes precedence. Enter that token without the `Bearer ` prefix.

The lookup sends the indicator to the selected gateway. Review sensitive values before submitting them.

## Results

Each lineage keeps its rank. File objects record image hashes and named processes reference their images. Parent and child references preserve the direction of execution relative to the submitted hash.

The module accepts both parent hashes and nested parent records. Only observation bounds supplied for an individual node populate first_seen and last_seen on that node's objects and attributes.

Derived attributes have `to_ids=false`. Missing observation bounds stay unset. An empty lookup returns a linked annotation.

[Endpoint Security API](https://apidocs.securitycloud.symantec.com/#/doc?id=process_chain_api) · [CBX API](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_process_chain) · [SES authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=ses_auth) · [CBX authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_auth)
