# RiskIQ Project Artifact Publish

This action targets the legacy PassiveTotal V2 Artifacts API. Verify access with your licensed deployment before enabling it. An unauthenticated probe to the historical public host returned HTTP 404. The Microsoft Graph threat intelligence API uses a different contract.

On the module server, set `RISKIQ_PROJECT_URL` to the HTTPS origin of a deployment that serves `/v2/artifact` and configure `RISKIQ_PROJECT_USERNAME`, `RISKIQ_PROJECT_API_KEY` and `RISKIQ_PROJECT_GUID`. Use a project with an appropriate visibility setting for your indicators.

Provide an `artifact_type` of `ip`, `domain` or `url` and an explicit `value`. The action looks up the value in that project before submitting it. It returns the artifact ID and checks for an ambiguous lookup.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
