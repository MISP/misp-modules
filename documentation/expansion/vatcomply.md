# VATComply VAT Validation

Check an organization VAT number against the VIES service via VATComply.

Run the `vatcomply` expansion on `text` attributes. Only accepts the VAT relation of a MISP organization object with a country prefix. Other text is rejected locally. A valid number does not verify that a sender represents the business. The returned postal address is omitted.

Returns a linked annotation with the validation result and any available registered business name. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://api.vatcomply.com/docs)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
