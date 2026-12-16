# Request Tracker Ticket

**Topics** [Automation and workflows](../mkdocs/topics.md#automation-and-workflows), [Case management](../mkdocs/topics.md#case-management)

Use this action in a MISP workflow to create or find a Request Tracker ticket
for one selected event. It uses [Request Tracker REST2](https://docs.bestpractical.com/rt/5.0.7/RT/REST2.html#Creating-Tickets),
available through the REST2 and token authentication extensions on RT 4.4
and integrated in RT 5.

Set `REQUEST_TRACKER_URL` to the HTTPS instance root and
`REQUEST_TRACKER_TOKEN` to a token with permission to view and create tickets
in the desired queue. Configure the numeric `queue_id` in the workflow.

The default preview returns the planned payload locally. With `dry_run` set
to false, the action searches the specified queue for the event UUID and
reuses a matching ticket on retries. Serialize runs for the same event and
queue to prevent concurrent creation. Request Tracker receives the MISP
event UUID and title. The result contains the ticket ID, URL and an
`annotation` object for use by downstream workflow steps. The annotation
carries any observation bounds explicitly supplied on the event.
