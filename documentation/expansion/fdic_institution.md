# FDIC BankFind Institutions

Find US bank records by registered organization name.

Run the `fdic_institution` expansion on `target-org`, `whois-registrant-org` attributes. Uses a quoted legal name, for example Bank of America, National Association. Multiple historical institutions can share a name. Verify the certificate before attributing a match. No API key is required.

Returns an annotation with up to five candidate names, FDIC certificates, cities, states and activity flags. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://banks.data.fdic.gov/docs/)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
