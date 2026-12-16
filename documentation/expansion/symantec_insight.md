# Symantec Threat Intel Insight

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Look up file and network reputation, confidence, prevalence and targeting in Symantec Threat Intel. Run `symantec_insight` on `sha256`, `domain`, `hostname`, `ip-src`, `ip-dst`, `url` attributes.

## Configuration

Set `region` to the gateway for your account. Use `us`, `eu` or `in` for Symantec Endpoint Security and `cbx-us` or `cbx-eu` for CBX.

Use an OAuth client with Threat Intel read access. Set `oauth_credentials` to the console's OAuth Credentials value, including the optional `Basic ` prefix. The module requests a short-lived access token for each lookup. A configured `token` takes precedence. Enter that token without the `Bearer ` prefix.

The lookup sends the indicator to the selected gateway. Review sensitive values before submitting them.

## Results

The reputation object maps BAD to malicious, GOOD to benign and UNKNOWN to unknown. The score is reputation confidence. Symantec's original verdict, prevalence, target countries and industries, actors, network categories and risk level are kept in the object text. Associated bulletins become linked report objects.

The module sets first_seen and last_seen on the reputation object and its attributes from firstSeen and lastSeen. Dates without a time use midnight UTC. Bulletin links do not inherit the indicator's observation dates. Update MISP object templates to include [reputation](https://github.com/MISP/misp-objects/tree/main/objects/reputation). The module includes the upstream definition for older PyMISP installations.

Derived attributes have `to_ids=false`. Missing observation bounds stay unset. An empty lookup returns a linked annotation.

[Endpoint Security API](https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api) · [CBX API](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight) · [SES authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=ses_auth) · [CBX authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_auth)
