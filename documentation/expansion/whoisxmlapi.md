# WhoisXML API Registration

Configure `apikey` and run `whoisxmlapi` on a `domain` attribute. The module
sends the normalized domain and key in an HTTPS POST body. Each lookup can
consume provider credits. Only submit domains you are authorized to share
with WhoisXML API.

The expansion returns a linked `whois` object with the domain, available
registrar name and registration dates. It accepts a registry-only response
when the registry identifies the requested domain. Conflicting domain names
produce an error. Contact details and raw WHOIS text are omitted.

For each date, the module tries the normalized UTC field from the registrar
and then the registry. If neither parses, it tries the original dates in the
same order. Compact dates such as `20240405` mean 5 April 2024.

| Provider field | MISP relation |
| --- | --- |
| `createdDateNormalized` or `createdDate` | `creation-date` |
| `updatedDateNormalized` or `updatedDate` | `modification-date` |
| `expiresDateNormalized` or `expiresDate` | `expiration-date` |

Registration dates and provider collection metadata are separate from
observations of the domain. The object inherits available `first_seen` and
`last_seen` values from the input attribute. Missing dates stay unset.

A successful lookup without usable registration details returns a linked
`annotation`. When the provider reports throttling (`NO_DATA`) and neither
record supplies usable details, the module returns a retryable error.
It does not retry automatically.

See the [request documentation](https://whois.whoisxmlapi.com/documentation/making-requests)
and [response fields and error codes](https://whois.whoisxmlapi.com/documentation/output).
