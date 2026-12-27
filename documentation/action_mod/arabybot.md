# ArabyBot WhatsApp Notification

**Topics** [Messaging and notifications](../mkdocs/topics.md#messaging-and-notifications)

The workflow action sends an event notification to one or more WhatsApp numbers
through [ArabyBot](https://arabybot.com), a hosted service that uses the official
WhatsApp Business API. It needs an ArabyBot account with a connected WhatsApp
number. Create a send key under Developer tools in its dashboard, and set it as
`ARABYBOT_SEND_KEY` on the module server.

| Parameter | Description |
| --- | --- |
| `recipients` | Comma-separated numbers with country code, such as `+33123456789`. WhatsApp groups are not supported. |
| `message_template` | Optional Jinja2 message. It can access `Event.info`, `Event.uuid`, `Event.date` and `Event.id`, and receives only those event fields. |
| `whatsapp_template` | Optional name of an approved WhatsApp template. Empty sends an ordinary text. |
| `whatsapp_template_language` | Language code of that template. Default: `en`. |
| `sender_number` | Optional number to send from, when the account has more than one. |

WhatsApp delivers an ordinary text only within 24 hours of the last message the
recipient sent to your number. For notifications that must arrive at any time,
create a WhatsApp template whose body has one variable, for example
`MISP reported: {{1}} Please check it.`, wait for its approval and set
`whatsapp_template`. The variable receives the rendered message on one line, with
its lines joined by `; `, because WhatsApp allows no line breaks there.

A text longer than 4096 characters, or a template variable longer than 800, is
cropped. Each number receives its own message, and a refused number does not stop
the next one. The action returns workflow success when the API accepted the
message for every number, which does not mean that it was delivered or read.
Errors leave out the numbers and the key. Requests are not retried, so rerunning
the action sends the notification again.

The message passes through ArabyBot and WhatsApp in readable form. Check that the
event's distribution and TLP allow that before enabling the action.

Run `pytest tests/test_arabybot.py` to verify the action with mocked delivery.
