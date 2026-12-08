# Check Point Management Block Group

Use this action with one MISP event. Set `operation` to `block` or `unblock`
and `value` to an IP address. The default `dry_run=true` previews locally.
Set it to `false` to send the workflow request.

Configure `CHECKPOINT_MANAGEMENT_URL` as the HTTPS origin of the Check Point
Management server, `CHECKPOINT_MANAGEMENT_API_KEY` as a scoped API key, and
`CHECKPOINT_MANAGEMENT_GROUP_UID` as the existing block group's UUID. The
group must be referenced by an administrator-managed policy. An optional
`CHECKPOINT_MANAGEMENT_EXCLUDED_NETWORKS` comma-separated list protects
trusted IPs and CIDRs from addition. The action uses the Management API
called by the Cortex Gaia responder.
[Check Point Management API](https://sc1.checkpoint.com/documents/latest/APIs/index.html)

The action adds or removes a single host membership, using a distinct host
object named for the IP. It publishes only the changes made in its session
and returns `publish_requested` with the task ID. Track publication and
install or deploy the policy through the normal administration workflow.
The linked MISP annotation records when the API acknowledged the request.
