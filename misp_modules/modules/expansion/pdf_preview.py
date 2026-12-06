import base64
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

REFERENCE = "https://poppler.freedesktop.org/"
MAX_INPUT = 20 * 1024 * 1024
MAX_OUTPUT = 16 * 1024 * 1024
mispattributes = {"input": ["attachment"], "format": "misp_standard"}
moduleconfig = ["max_pages", "max_dimension"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "PDF Page Preview",
    "description": "Render bounded local JPEG previews of PDF attachment pages.",
    "module-type": ["expansion"],
    "requirements": ["pymisp", "Poppler pdftoppm"],
    "features": "Renders JPEG page previews locally and returns them as linked image objects.",
    "references": [REFERENCE],
    "input": "A PDF attachment.",
    "output": "One linked image object for each rendered PDF page.",
}


class PreviewError(ValueError):
    pass


def _integer(config, field, default, minimum, maximum):
    value = config.get(field)
    if value in (None, ""):
        return default
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not minimum <= int(value) <= maximum:
        raise PreviewError(f"{field} must be an integer between {minimum} and {maximum}.")
    return int(value)


def _pdf(attribute):
    encoded = attribute.get("data")
    if not isinstance(encoded, str) or not encoded:
        raise PreviewError("The PDF attachment data is required.")
    if len(encoded) > 4 * ((MAX_INPUT + 2) // 3):
        raise PreviewError("PDF attachments are limited to 20 MiB.")
    data = base64.b64decode(encoded, validate=True)
    if len(data) > MAX_INPUT:
        raise PreviewError("PDF attachments are limited to 20 MiB.")
    if not re.search(rb"%PDF-[12]\.[0-9]", data[:1024]):
        raise PreviewError("The attachment does not have a PDF header.")
    return data


def _render(data, max_pages, dimension):
    program = shutil.which("pdftoppm")
    if not program:
        raise PreviewError("Install Poppler pdftoppm on the module server.")
    with TemporaryDirectory(prefix="misp-pdf-preview-") as directory:
        path = Path(directory)
        sample = path / "sample.pdf"
        sample.write_bytes(data)
        result = subprocess.run(
            [
                program,
                "-f",
                "1",
                "-l",
                str(max_pages),
                "-scale-to",
                str(dimension),
                "-jpeg",
                "-jpegopt",
                "quality=85",
                str(sample),
                str(path / "preview"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
        if result.returncode:
            raise PreviewError(f"Poppler could not render the PDF (exit code {result.returncode}).")
        files = []
        size = 0
        for image in path.glob("preview-*.jpg"):
            page = re.fullmatch(r"preview-([0-9]{1,6})\.jpg", image.name)
            if not page or not 1 <= int(page[1]) <= max_pages:
                raise PreviewError("Poppler returned an unexpected page number.")
            size += image.stat().st_size
            if size > MAX_OUTPUT:
                raise PreviewError("The rendered page previews exceed 16 MiB.")
            content = image.read_bytes()
            if not content.startswith(b"\xff\xd8") or not content.endswith(b"\xff\xd9"):
                raise PreviewError("Poppler returned an invalid JPEG preview.")
            files.append((int(page[1]), content))
        if not files:
            raise PreviewError("Poppler returned no page previews.")
        return sorted(files)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "attachment":
            raise PreviewError("A PDF attachment attribute with a UUID is required.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise PreviewError("The config must be a JSON object.")
        max_pages = _integer(config, "max_pages", 5, 1, 10)
        dimension = _integer(config, "max_dimension", 1200, 320, 2000)
        images = _render(_pdf(attribute), max_pages, dimension)
        event = MISPEvent()
        event.add_attribute(**attribute)
        for page, data in images:
            image = MISPObject("image")
            image.comment = f"PDF page {page} preview"
            name = f"page-{page}.jpg"
            image.add_attribute("filename", value=name, to_ids=False)
            image.add_attribute("attachment", value=name, data=base64.b64encode(data).decode(), to_ids=False)
            image.add_reference(attribute["uuid"], "derived-from")
            set_observation_window(image, attribute.get("first_seen"), attribute.get("last_seen"))
            event.add_object(image)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except PreviewError as exc:
        return {"error": str(exc)}
    except subprocess.TimeoutExpired:
        return {"error": "PDF page rendering timed out."}
    except (OSError, KeyError, TypeError, ValueError):
        return {"error": "Invalid PDF preview request or attachment."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
