import base64
import io
import json

import docx

from misp_modules.modules.expansion import docx_enrich


def extract(document):
    buffer = io.BytesIO()
    document.save(buffer)
    data = base64.b64encode(buffer.getvalue()).decode()
    result = docx_enrich.handler(json.dumps({"attachment": "sample.docx", "data": data}))
    assert [entry["types"] for entry in result["results"]] == [["freetext"], ["text"]]
    assert result["results"][0]["values"] == result["results"][1]["values"]
    return result["results"][0]["values"].split("\n")[1:]


def test_body_and_tables_keep_their_order():
    document = docx.Document()
    document.add_paragraph("body")
    document.add_table(1, 1).cell(0, 0).text = "cell"
    assert extract(document) == ["body", "cell"]


def test_text_of_nested_tables():
    document = docx.Document()
    outer = document.add_table(1, 1).cell(0, 0)
    outer.text = "outer"
    inner = outer.add_table(1, 1).cell(0, 0)
    inner.text = "inner"
    inner.add_table(1, 1).cell(0, 0).text = "innermost"
    lines = extract(document)
    assert [line for line in lines if line] == ["outer", "inner", "innermost"]


def test_text_of_headers_and_footers():
    document = docx.Document()
    document.add_paragraph("body")
    section = document.sections[0]
    section.different_first_page_header_footer = True
    section.header.paragraphs[0].text = "header"
    section.footer.paragraphs[0].text = "footer"
    section.first_page_header.paragraphs[0].text = "first header"
    section.even_page_footer.paragraphs[0].text = "even footer"
    lines = extract(document)
    assert lines[0] == "body"
    assert sorted(lines[1:]) == ["even footer", "first header", "footer", "header"]


def test_table_in_a_header():
    document = docx.Document()
    header = document.sections[0].header
    header.add_table(1, 1, document.sections[0].page_width).cell(0, 0).text = "header cell"
    assert "header cell" in extract(document)


def test_header_shared_by_two_sections_is_read_once():
    document = docx.Document()
    document.sections[0].header.paragraphs[0].text = "shared"
    document.add_section()
    assert extract(document).count("shared") == 1
