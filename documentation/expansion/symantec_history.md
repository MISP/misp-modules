# Symantec Threat Intel Network History

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation)

Retrieve Symantec category changes and risk level history for a network indicator. Run `symantec_history` on `domain`, `hostname`, `ip-src`, `ip-dst`, `url` attributes.

## Configuration

Set `region` to the gateway for your account. Use `us`, `eu` or `in` for Symantec Endpoint Security and `cbx-us` or `cbx-eu` for CBX.

Use an OAuth client with Threat Intel read access. Set `oauth_credentials` to the console's OAuth Credentials value, including the optional `Basic ` prefix. The module requests a short-lived access token for each lookup. A configured `token` takes precedence. Enter that token without the `Bearer ` prefix.

The lookup sends the indicator to the selected gateway. Review sensitive values before submitting them.

## Results

Each update becomes a separate annotation linked to the input. Categories and risk levels have independent timelines. The modification date records when Symantec updated that entry.

Only explicit observation dates populate first_seen and last_seen. An update timestamp describes a change in assessment and stays in modification-date.

Derived attributes have `to_ids=false`. Missing observation bounds stay unset. An empty lookup returns a linked annotation.

[Endpoint Security API](https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api) · [CBX API](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight) · [SES authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=ses_auth) · [CBX authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_auth)
