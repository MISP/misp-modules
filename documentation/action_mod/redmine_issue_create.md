# Redmine Issue Create

**Topics** [Automation and workflows](../mkdocs/topics.md#automation-and-workflows), [Case management](../mkdocs/topics.md#case-management)

Create an issue for one selected MISP event through the
[Redmine REST API](https://www.redmine.org/projects/redmine/wiki/Rest_Issues#Creating-an-issue).
Set `REDMINE_URL` to the HTTPS instance root (including its path prefix, if
any) and `REDMINE_API_KEY` on the module server.

Set the numeric `project_id` for the workflow action and optionally set
`tracker_id`. The issue contains the event title and UUID. The default
`dry_run=true` returns the planned payload locally. Set `dry_run=false` to
create a ticket and return its ID and URL. Each live invocation attempts one
creation. Check Redmine before retrying a request with an uncertain outcome.

Run `pytest tests/test_redmine_issue_create.py` for mocked workflow tests.
