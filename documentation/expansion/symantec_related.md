# Symantec Threat Intel Related Indicators

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Find indicators that Symantec associates with a file or network indicator. Run `symantec_related` on `sha256`, `domain`, `hostname`, `ip-src`, `ip-dst`, `url` attributes.

## Configuration

Set `region` to the gateway for your account. Use `us`, `eu` or `in` for Symantec Endpoint Security and `cbx-us` or `cbx-eu` for CBX.

Use an OAuth client with Threat Intel read access. Set `oauth_credentials` to the console's OAuth Credentials value, including the optional `Basic ` prefix. The module requests a short-lived access token for each lookup. A configured `token` takes precedence. Enter that token without the `Bearer ` prefix.

The lookup sends the indicator to the selected gateway. Review sensitive values before submitting them.

## Results

Each distinct indicator becomes a file, domain-ip or url object. Reference comments record Symantec's relationship reasons. A shared actor or signature alone does not establish a DNS resolution or a malicious verdict.

The module sends only the hostname of a URL for this domain-level lookup. Explicit first_seen and last_seen values apply to the related group that reported them. Input dates are never copied to other indicators.

Derived attributes have `to_ids=false`. Missing observation bounds stay unset. An empty lookup returns a linked annotation.

[Endpoint Security API](https://apidocs.securitycloud.symantec.com/#/doc?id=related_api) · [CBX API](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_data_related) · [SES authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=ses_auth) · [CBX authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_auth)
