# AWS Lambda Reporting Job

**Topics** [Automation and workflows](../mkdocs/topics.md#automation-and-workflows)

Install `boto3` on the module server and set `MISP_AWS_LAMBDA_FUNCTION_ARN` to a reporting function ARN with a version or alias. The region is taken from the ARN. Give the module server's AWS role permission to invoke that exact function using the SDK credential chain.

The action invokes the chosen function asynchronously. The payload is a JSON object with the single string field `misp_event_uuid`. The annotation records AWS queue acceptance. Inspect the chosen function's execution logs for the report outcome.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
