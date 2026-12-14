# Fin Codes BIC Lookup

Identify a financial institution by its BIC using Fin Codes API, formerly SwiftCodesAPI.

Run the `fincodes_bic` expansion on `bic` attributes. Configure `apikey` before use. Sends an eight or eleven character BIC using bearer authentication. No account number or payment data is requested. This directory entry does not validate any payment or account holder.

Returns an organization object with the bank name, BIC and available city, country and branch details. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://docs.fincodesapi.com/)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
