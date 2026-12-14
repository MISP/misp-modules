# Veriphone

Enrich an international phone number using Veriphone.

Run the `veriphone` expansion on `phone-number`, `whois-registrant-phone` attributes. Configure `apikey` before use. Only an E.164 number beginning with + is submitted. Uses the standard v3 mode with bearer authentication, which costs one credit for a verification. Carrier and line type describe the original allocation. Current carrier lookup is disabled. These results do not establish ownership, reachability or physical location.

Returns a phone-number object with available country and provider classification. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://veriphone.io/docs/v3)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
