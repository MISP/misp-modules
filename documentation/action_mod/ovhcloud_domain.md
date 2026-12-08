# OVHcloud Domain Response

Install the `ovh` Python SDK on the module server and set `OVHCLOUD_APPLICATION_KEY`, `OVHCLOUD_APPLICATION_SECRET` and `OVHCLOUD_CONSUMER_KEY`. The optional `OVHCLOUD_ENDPOINT` takes `ovh-eu`, `ovh-ca` or `ovh-us` and defaults to `ovh-eu`. The optional `OVHCLOUD_SUBSIDIARY` defaults to `FR`.

Provide an exact `domain`. The `availability` operation creates a temporary cart and checks for offers to register the domain. The `quote` operation adds a one-year registration to the cart when there is one eligible offer and returns the cart ID, amount and currency. Purchase and payment are completed through OVHcloud.

For `redirect`, set `OVHCLOUD_REDIRECT_ZONE` to the approved, managed domain and `OVHCLOUD_REDIRECT_TARGET` to the fixed HTTPS destination. The module checks the current apex and www records, updates or creates a permanent web redirect for both and requests a zone refresh. If a call fails midway, inspect the zone and re-run with the same destination to converge on the intended configuration.

The action defaults to dry run. Set `dry_run` to `false` to execute. The result includes a MISP annotation linked to the active event, with `first_seen` and `last_seen` set to the outcome observation time. After an ambiguous response, verify the provider's outcome before retrying.
