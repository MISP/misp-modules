# Kaspersky Security Center Certificate

**Topics** [Certificates and keys](../mkdocs/topics.md#certificates-and-keys), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a signing certificate in the KSC Application Control inventory by thumbprint. Run `ksc_certificate` on `x509-fingerprint-sha1`, `x509-fingerprint-sha256` attributes.

Matches the exact binary thumbprint stored in ACExeFileCertificatesSrvViewName and returns the issuer, subject, serial number and validity dates. Returns x509 objects.

## Configuration

Set `MISP_KSC_URL` in the misp-modules service environment to the Administration Server HTTPS origin, for example `https://ksc.example.org:13299`. The client adds `/api/v1.0/`. For a private CA, set `REQUESTS_CA_BUNDLE` to the trusted PEM bundle.

Use a read-only account with access to the relevant KSC records. Configure `token` with a KSC token without the `KSCT` prefix. Alternatively, leave `token` empty and configure `username` and `password` for an internal KSC account. The module opens and closes a session for each lookup.

## Results

Certificate validity dates populate `validity-not-before` and `validity-not-after`. This view supplies no observation window.

The lookup sends the attribute value to KSC. Use exact values without wildcards. Empty searches return a linked annotation. More than 100 matches produce an error so results are never silently truncated. Derived attributes have `to_ids=false`. Review local data before sharing.

[KSC 15.1 Open API](https://support.kaspersky.com/ksc/15.1/211453) · [KSC field reference](https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00156.html)
