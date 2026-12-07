import base64
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from misp_modules.modules.expansion import pdf_preview

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
PDF = b"%PDF-1.6\nsynthetic"
JPEG = b"\xff\xd8synthetic\xff\xd9"


def query(data=PDF, **config):
    return json.dumps(
        {
            "attribute": {
                "type": "attachment",
                "uuid": UUID,
                "value": "sample.pdf",
                "data": base64.b64encode(data).decode(),
                "first_seen": "2023-11-14T22:13:20Z",
            },
            "config": config,
        }
    )


def test_local_renderer_orders_pages_and_returns_linked_images():
    def run(args, **kwargs):
        assert args[1:7] == ["-f", "1", "-l", "2", "-scale-to", "800"]
        assert kwargs["timeout"] == 30 and "shell" not in kwargs
        assert Path(args[-2]).read_bytes() == PDF
        Path(f"{args[-1]}-02.jpg").write_bytes(JPEG)
        Path(f"{args[-1]}-01.jpg").write_bytes(JPEG)
        return subprocess.CompletedProcess(args, 0)

    with patch.object(pdf_preview.shutil, "which", return_value="/usr/bin/pdftoppm"):
        with patch.object(pdf_preview.subprocess, "run", side_effect=run):
            result = pdf_preview.handler(query(max_pages=2, max_dimension=800))["results"]
    assert [obj["comment"] for obj in result["Object"]] == ["PDF page 1 preview", "PDF page 2 preview"]
    assert result["Attribute"][0]["data"] == base64.b64encode(PDF).decode()
    for obj in result["Object"]:
        assert obj["first_seen"] == "2023-11-14T22:13:20+00:00"
        assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
        assert (
            base64.b64decode(next(a["data"] for a in obj["Attribute"] if a["object_relation"] == "attachment")) == JPEG
        )


def test_invalid_input_and_limits_do_not_invoke_poppler():
    with patch.object(pdf_preview, "_render") as render:
        assert "PDF header" in pdf_preview.handler(query(b"not a PDF"))["error"]
        assert "max_pages" in pdf_preview.handler(query(max_pages=99))["error"]
    render.assert_not_called()


def test_timeout_and_missing_poppler():
    with patch.object(pdf_preview, "_render", side_effect=subprocess.TimeoutExpired("pdftoppm", 30)):
        assert "timed out" in pdf_preview.handler(query())["error"]
    with patch.object(pdf_preview.shutil, "which", return_value=None):
        assert "Install Poppler" in pdf_preview.handler(query())["error"]
