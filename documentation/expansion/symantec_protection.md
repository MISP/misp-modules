# Symantec Threat Intel Protection

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve Symantec protection records for a file hash, domain or CVE identifier. Run `symantec_protection` on `sha256`, `domain`, `hostname`, `vulnerability` attributes.

## Configuration

Set `region` to the gateway for your account. Use `us`, `eu` or `in` for Symantec Endpoint Security and `cbx-us` or `cbx-eu` for CBX.

Use an OAuth client with Threat Intel read access. Set `oauth_credentials` to the console's OAuth Credentials value, including the optional `Basic ` prefix. The module requests a short-lived access token for each lookup. A configured `token` takes precedence. Enter that token without the `Bearer ` prefix.

The lookup sends the indicator to the selected gateway. Review sensitive values before submitting them.

## Results

Each named detection becomes an av-signature object with its Symantec technology and first definition set version. Records without a signature are preserved as annotations.

Use a CVE identifier for vulnerability attributes. Definition versions are identifiers, even when they resemble dates. Only explicit observation bounds populate first_seen and last_seen. Empty results do not imply that an indicator is safe. CBX protection lookups may require ses_threat_intel_api_access.

Derived attributes have `to_ids=false`. Missing observation bounds stay unset. An empty lookup returns a linked annotation.

[Endpoint Security API](https://apidocs.securitycloud.symantec.com/#/doc?id=protection) · [CBX API](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_protected) · [SES authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=ses_auth) · [CBX authentication](https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_auth)
