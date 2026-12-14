# Kickbox Disposable Email

Check whether Kickbox classifies an email domain as disposable.

Run the `kickbox_disposable` expansion on `email-src`, `email-dst`, `email`, `domain` attributes. Only the normalized domain is sent to the free disposable domain endpoint. The mailbox name stays local. A negative flag does not establish mailbox validity or trustworthiness.

Returns an annotation recording the disposable domain flag. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://open.kickbox.com/)
