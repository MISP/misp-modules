# Telegram Notification

**Topics** [Messaging and notifications](../mkdocs/topics.md#messaging-and-notifications)

The workflow action posts a plain-text notification through the
[Telegram Bot API](https://core.telegram.org/bots/api#sendmessage).
Set `TELEGRAM_BOT_TOKEN` and the numeric `TELEGRAM_CHAT_ID` on the module
server. Use a bot that has permission to send messages to that chat.

The default message contains the event title and UUID. Set `message_template`
to choose a different Jinja2 message. The template can access `Event.info`,
`Event.uuid`, `Event.date` and `Event.id`. It receives only those event fields.
Telegram link previews are disabled.

The action returns workflow success after Telegram acknowledges the message.
If the request fails after Telegram received it, rerunning the action may
produce another notification. Run `pytest tests/test_telegram.py` to verify
the action with mocked delivery.
