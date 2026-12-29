import json
from base64 import b64encode
from io import BytesIO

import pytest

openpyxl = pytest.importorskip("openpyxl")
pytest.importorskip("pandas")

from misp_modules.modules.expansion import xlsx_enrich as module  # noqa: E402


def enrich(sheets):
    workbook = openpyxl.Workbook()
    workbook.remove(workbook.active)
    for title, rows in sheets.items():
        sheet = workbook.create_sheet(title)
        for row in rows:
            sheet.append(row)
    content = BytesIO()
    workbook.save(content)
    query = {"attachment": "test.xlsx", "data": b64encode(content.getvalue()).decode()}
    results = module.handler(json.dumps(query))["results"]
    assert [result["types"] for result in results] == [["freetext"], ["text"]]
    assert results[0]["values"] == results[1]["values"]
    return results[0]["values"]


def test_all_sheets_are_read():
    content = enrich({
        "Network": [["indicator"], ["198.51.100.7"]],
        "Files": [["indicator"], ["d41d8cd98f00b204e9800998ecf8427e"]],
    })
    assert "198.51.100.7" in content
    assert "d41d8cd98f00b204e9800998ecf8427e" in content


def test_empty_sheets_are_skipped():
    expected = "      header\n0  xlsx test"
    assert enrich({"Sheet1": [["header"], ["xlsx test"]]}) == expected
    assert enrich({"Sheet1": [["header"], ["xlsx test"]], "Sheet2": []}) == expected
