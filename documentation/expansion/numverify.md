# Numverify

Enrich an international phone number using Numverify.

Run the `numverify` expansion on `phone-number`, `whois-registrant-phone` attributes. Configure `apikey` before use. Only an E.164 number beginning with + is submitted. Uses HTTPS to check validity, line type and carrier. The number and API key are query parameters that may appear in HTTP logs. These results do not establish ownership, reachability or physical location.

Returns a phone-number object with available country and provider classification. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://docs.apilayer.com/numverify/docs/getting-started)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
