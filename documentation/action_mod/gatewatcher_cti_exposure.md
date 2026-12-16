# Gatewatcher CTI Exposure Summary

**Topics** [Data breaches and exposure](../mkdocs/topics.md#data-breaches-and-exposure)

Configure `GATEWATCHER_CTI_API_KEY` and `GATEWATCHER_CTI_DOMAIN` on the module server. The domain must belong to your organization. The optional `GATEWATCHER_CTI_URL` configures the HTTPS origin and defaults to `https://api.client.lastinfosec.com`.

Provide the exact configured `domain` and an optional `minutes` lookback from 1 to 10080, defaulting to 60 minutes. The action queries Gatewatcher CTI Identity for this window. It reports the number of unique matching email accounts without copying addresses, breach records or credential material into MISP.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the earliest and latest matching record modification times within the lookback window when available. They otherwise record the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
