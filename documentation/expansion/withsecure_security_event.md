# WithSecure Elements Security Event

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a security event by ID or recent events for a device UUID or email target. Links security events to the reported device, file, URL, EDR incident or case when available.

## Configuration

Create [Elements API credentials](https://connect.withsecure.com/getting-started/elements/) with the `connect.api.read` scope. Set `client_id` and `client_secret` for `withsecure_security_event`. Set `organization_id` to an organization UUID to select the scope. Leaving it blank uses the client's default organization, which may include child companies.

## Lookup

The attribute type selects the [Elements API](https://connect.withsecure.com/api-reference/elements/) query.

| Input | Query |
| --- | --- |
| `text` | Get a single retained event by ID, such as `07a286cc-99ba-3538-8997-557076ff95ab_0`, via `GET /security-events/v1/security-events/{eventId}`. |
| `uuid` | Find Endpoint Protection and EDR events for a device UUID. |
| `email`, `email-src`, `email-dst`, `target-email` | Find Collaboration Protection events targeting this mailbox. |

Device and mailbox lookups send the attribute value as `targetId` to `POST /security-events/v1/security-events` with a 24-hour persistence window ending at query time. Only records that identify the requested target are included. For a case notification, use its event ID.

The module links an `event` to matching `device`, `file`, `url` and `incident` objects. It converts defanged HTTP(S) schemes to their original form without visiting URLs. It omits raw messages and user fields. Review URLs and local file paths before sharing.

## Observation times

- A single event's `clientTimestamp` sets both native bounds on the event, its observables and their attributes. The module accepts ISO 8601 and the [engine-specific](https://connect.withsecure.com/api-reference/security-events/) millisecond timestamps. It leaves missing observation times unset even when backend receipt and persistence times exist.
- An EDR incident's `initialDetectionTimestamp` supplies only `first_seen`.
- Case activity has its own interval. The linked incident and its attributes use `activityFirst` and `activityLast` in Unix milliseconds for `first_seen` and `last_seen`.

## Result handling

Derived attributes have `to_ids=false`. Empty result lists produce a linked annotation. Queries exceeding 100 records or 10 pages return an error without partial results.
