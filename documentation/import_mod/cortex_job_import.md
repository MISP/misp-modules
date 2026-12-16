# Cortex Job Report Import

**Topics** [Automation and workflows](../mkdocs/topics.md#automation-and-workflows)

Upload the saved JSON response from Cortex's `GET /api/job/{id}/report`
endpoint or the JSON output of a successful Cortex worker. The import
runs locally on the MISP module server. It accepts files up to 5 MiB and
up to 1,000 artifacts.

The report becomes an `annotation`. The original observable and extracted
IP addresses, hostnames, domains, URLs, email addresses, file hashes and
file metadata become linked MISP objects with IDS disabled. The annotation
records summary, job identity and analysis dates, along with counts of
imported and skipped artifacts. Where explicit observation bounds are
present, the objects carry native `first_seen` and `last_seen`. Standard
Cortex job start and end dates are report metadata.

Cortex TLP and artifact tags are retained as source metadata. Set event
distribution in MISP according to the sharing restrictions of the source
report. Enable `include_full` to attach the worker's `full` field to the
annotation as JSON. This field accepts any JSON value. For downloaded
artifacts, the import covers the file metadata available in the JSON report.
