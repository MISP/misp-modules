# Microsoft Graph TLS Certificate

**Topics** [Certificates and keys](../mkdocs/topics.md#certificates-and-keys)

Enable `microsoft_graph_certificate` with **ThreatIntelligence.Read.All**. Provide a Microsoft Graph `token` or configure `tenant_id`, `client_id` and `client_secret` for the application credentials flow. The module uses the global Microsoft Graph v1.0 endpoint.

Run the expansion on an `x509-fingerprint-sha1` attribute. Graph searches for the exact SHA-1. The module checks the returned digest and maps the serial number, issuer, subject, alternative DNS names, IP addresses and validity dates to an `x509` object.

Only `firstSeenDateTime` and `lastSeenDateTime` set the observation window. Certificate issue and expiration dates are separate validity attributes. The module sets native `first_seen` and `last_seen` on objects and their attributes when available. It preserves partial dates and leaves the original attribute unchanged.

The lookup sends the attribute value to Microsoft. Derived attributes use `to_ids=false`. Review the results and sharing permissions before distributing the event.

[security-threatintelligence-list-sslcertificates](https://learn.microsoft.com/en-us/graph/api/security-threatintelligence-list-sslcertificates?view=graph-rest-1.0)
