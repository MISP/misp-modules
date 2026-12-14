# Twilio Basic Lookup

Enrich an international phone number using Twilio Basic Lookup.

Run the `twilio_lookup` expansion on `phone-number`, `whois-registrant-phone` attributes. Configure `api_key_sid` and `api_key_secret` before use. Only an E.164 number beginning with + is submitted. Uses the basic Lookup v2 endpoint with a Twilio API key SID and secret over HTTP Basic authentication. Does not request any paid data packages or caller identity. These results do not establish ownership, reachability or physical location.

Returns a phone-number object with available country and provider classification. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://www.twilio.com/docs/lookup/v2-api)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
