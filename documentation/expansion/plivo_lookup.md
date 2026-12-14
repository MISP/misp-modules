# Plivo Carrier Lookup

Enrich an international phone number using Plivo Carrier Lookup.

Run the `plivo_lookup` expansion on `phone-number`, `whois-registrant-phone` attributes. Configure `auth_id` and `auth_token` before use. Only an E.164 number beginning with + is submitted. Requests carrier name, line type and portability status from the paid Plivo Lookup endpoint. Standard Plivo lookup charges apply. These results do not establish ownership, reachability or physical location.

Returns a phone-number object with available country and provider classification. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://www.plivo.com/docs/lookup/overview)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
