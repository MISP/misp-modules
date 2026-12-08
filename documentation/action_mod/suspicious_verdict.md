# Suspicious Investigation Verdict

Configure `SUSPICIOUS_URL` as the HTTPS origin and `SUSPICIOUS_API_TOKEN` on the module server. Provide an explicit numeric `investigation_id` and a `verdict` of `SAFE`, `SUSPICIOUS` or `DANGEROUS`. The action uses the Cortex responder's global classification values of score 10 and confidence 100.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
