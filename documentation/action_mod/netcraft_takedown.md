# Netcraft Takedown Request

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing), [Takedowns](../mkdocs/topics.md#takedowns), [URLs and web archives](../mkdocs/topics.md#urls-and-web-archives)

Set `NETCRAFT_TAKEDOWN_URL` to the exact HTTPS submission endpoint supplied by Netcraft. Configure `NETCRAFT_TAKEDOWN_API_TOKEN` for bearer authentication, or set both `NETCRAFT_TAKEDOWN_USERNAME` and `NETCRAFT_TAKEDOWN_PASSWORD` for an installation using Basic authentication.

Set `value` to a reviewed phishing URL or an exact hostname. A hostname is submitted as an HTTPS URL. The action sends the URL as the `attack` field. Review query values and other information for disclosures before enabling submission. Confirm completion or withdrawal in the provider console.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
