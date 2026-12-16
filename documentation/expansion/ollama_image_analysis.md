# Ollama Image Analysis

**Topics** [File and media analysis](../mkdocs/topics.md#file-and-media-analysis)

Run this expansion on an image attachment to produce a visual description, an OCR transcription, or both. It accepts single-frame PNG, JPEG and WebP files up to 10 MiB and 20 megapixels. The resulting `image-analysis` object references the original attachment and records the engine and model. The same template can store text from a dedicated OCR engine such as Tesseract.

## Setup

1. On the Ollama host, run `ollama pull ornith-1.5:9b`.
2. If Ollama runs on another host or container, set `MISP_OLLAMA_URL` in the misp-modules service environment to its HTTP(S) base URL. The default is `http://127.0.0.1:11434`, as seen by misp-modules.
3. Enable **Ollama Image Analysis** in MISP's enrichment module settings. Update the MISP server's object templates when deploying the `image-analysis` template for normal template-based editing. The module bundles the definition to construct the result independently of the PyMISP version.

The module sends the original image bytes to the configured Ollama server. Use an instance approved for the attachments you process. Ollama can enforce local-only inference with `OLLAMA_NO_CLOUD=1` on its server. [Ollama FAQ](https://docs.ollama.com/faq#how-do-i-disable-ollama-s-cloud-features)

## Module settings

| Setting | Default | Use |
| --- | --- | --- |
| `model` | `ornith-1.5:9b` | Choose an installed vision model that supports structured output. |
| `mode` | `describe` | Use `describe` for a description, `ocr` for visible text, or `both` for both fields. |
| `timeout` | `120` | Set the Ollama read timeout in seconds, from 1 to 240. MISP and misp-modules also apply their own request timeouts. |

If OCR finds no text, the expansion omits the OCR field. An OCR-only request in that case returns no object. Review the description and transcription before using them as evidence. OCR output preserves internal line breaks and requires analyst review before indicator extraction.

[Ollama vision API](https://docs.ollama.com/capabilities/vision) · [Ornith-1.5 model tags](https://ollama.com/library/ornith-1.5)
