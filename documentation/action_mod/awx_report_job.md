# AWX Reporting Job

Configure `AWX_URL` as the HTTPS origin, `AWX_API_TOKEN` as the OAuth token and `AWX_REPORT_TEMPLATE_ID` as the ID of an existing reporting job template. Give the token's identity permission to execute that template. Define a survey accepting the string `misp_event_uuid` or configure the template to accept this variable on launch.

The action launches the configured template and returns the queued job ID. MISP sends only the event UUID as an extra variable. Use the job ID to track the report in AWX.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
