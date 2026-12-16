# Carbon Black EDR Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve an on-premises Carbon Black EDR alert by its unique ID. Run `carbonblack_edr_alert` on `uuid` attributes.

## Configuration

Set `MISP_CARBONBLACK_EDR_URL` in the misp-modules service environment to the on-premises HTTPS origin, for example `https://edr.example.org`. For a private CA, configure `REQUESTS_CA_BUNDLE` with a trusted CA bundle. Set `api_token` in MISP to an EDR API token with read access to `GET /api/v2/alert`.

## Results

Checks the alert UUID and returns its type, severity, status, sensor and hostname in an EDR report. Includes the affected process and file digest when present.

Supply the `unique_id` from alert search results. The module checks for incomplete searches and uses the creation time for both observation bounds.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/) · [Authentication](https://developer.carbonblack.com/reference/enterprise-response/authentication/)
