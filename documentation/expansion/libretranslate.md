# LibreTranslate

**Topics** [Data conversion and reporting](../mkdocs/topics.md#data-conversion-and-reporting)

Translate a `text`, `comment`, `email-subject`, or `email-body` attribute into a MISP `translation` object. The object records the original and translated text, the language codes when available, and LibreTranslate as the service. A `derived-from` reference links the result to the original attribute.

Enable `Plugin.Enrichment_libretranslate_enabled` in MISP's plugin settings. Configure the following fields under `Plugin.Enrichment_libretranslate_`, or set server-local defaults for the `libretranslate` module in the [misp-modules configuration file](../mkdocs/module-config.md).

| Setting | Value |
| --- | --- |
| `url` | Required. LibreTranslate base URL, such as `http://libretranslate:5000` or `https://translate.example.org/libretranslate`. The module appends `/translate`. |
| `api_key` | Optional unless the configured instance requires it. |
| `source_language` | Language code supported by the instance. Defaults to `auto` for language detection. |
| `target_language` | Language code supported by the instance. Defaults to `en`. |

Running the expansion sends the selected attribute value as plain text to the configured instance. Use an instance appropriate for the sensitivity of the text.

Example request to `POST /query`:

```json
{
  "module": "libretranslate",
  "attribute": {
    "type": "text",
    "uuid": "5b582d80-7a7e-4b6a-9f22-77656e72bb3b",
    "value": "Bonjour tout le monde"
  },
  "config": {
    "url": "http://libretranslate:5000",
    "target_language": "en"
  }
}
```
