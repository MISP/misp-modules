# Jupyter Reporting Notebook

Install Papermill and a Python 3 kernel on the module server. Set `MISP_JUPYTER_REPORT_NOTEBOOK` to the absolute path of a reviewed reporting notebook maintained by the server administrator. Give the module server's identity access to the notebook and to any report destination it uses. Store the notebook in a directory writable only by trusted administrators.

Add a Papermill `parameters` cell declaring the string `misp_event_uuid`. The module passes the event UUID as a raw string to that notebook and runs it in a temporary directory. The kernel execution has a 240-second cell timeout and the action has a 300-second process timeout. The action deletes the temporary notebook after execution and records completion. Configure final report delivery inside the reviewed notebook.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
