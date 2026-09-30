import csv
import io
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import PurePath


class ChecklistFileError(ValueError):
    pass


class ChecklistFileParser:
    def parse(self, filename: str, content: bytes) -> str:
        suffix = PurePath(filename).suffix.lower()
        if suffix == ".xlsx":
            return self._parse_xlsx(content)
        if suffix in {".csv", ".txt"}:
            return self._parse_csv_or_text(content)
        if suffix == ".xls":
            raise ChecklistFileError("Legacy .xls files are not supported yet. Save as .xlsx or .csv.")
        raise ChecklistFileError("Unsupported checklist file type. Upload .xlsx, .csv, or .txt.")

    def _parse_csv_or_text(self, content: bytes) -> str:
        text = content.decode("utf-8-sig", errors="replace")
        sample = text[:1024]
        if "," not in sample and "\t" not in sample:
            return self._parse_text_checklist(text)

        dialect = csv.excel_tab if "\t" in sample and "," not in sample else csv.excel
        rows = list(csv.reader(io.StringIO(text), dialect=dialect))
        return self._rows_to_checklist(rows)

    #: A configuration uploaded into the checklist field is the mistake this
    #: guard exists for. A checklist is a short list of sentences; a
    #: configuration is long and full of vendor syntax, so it is told apart by
    #: shape rather than by demanding a prefix on every line.
    _MARKUP_LINE = re.compile(r"^\s*<[a-z?/!]", re.I)

    _CONFIG_LINE = re.compile(
        r"^\s*(?:!|#|<[a-z?/]|"
        r"(?:no|set|config|edit|next|end|exit|interface|ip|ipv6|access-list|access-group|"
        r"switchport|spanning-tree|snmp|snmp-server|line|vlan|hostname|description|"
        r"policy-map|class-map|object|object-group|route|router|aaa|logging|ntp|"
        r"username|crypto|nat|zone|service|address)\b)",
        re.I,
    )

    def _parse_text_checklist(self, text: str) -> str:
        """A checklist of test-case names, or the legacy `contains:` lines.

        Requiring every line to start with `contains:` or `not:` was right when
        a row could only be a substring search. A row is now the *name of a test
        case* -- "Administrative session timeout must be configured" -- which
        carries no prefix, so the prefix cannot be what makes a file valid.
        """
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines:
            return ""
        # Markup is unambiguous and needs no length: three lines of XML are a
        # configuration fragment, never a checklist.
        markup = sum(1 for line in lines if self._MARKUP_LINE.match(line))
        # Otherwise vendor-syntax density, not a prefix on every line: a
        # checklist is a handful of English sentences, a configuration is mostly
        # keywords. The length floor keeps a short checklist whose rows begin
        # "Service objects..." or "Route table..." from tripping it.
        syntax = sum(1 for line in lines if self._CONFIG_LINE.match(line))
        if (markup and markup >= len(lines) * 0.5) or (
            len(lines) >= 10 and syntax >= len(lines) * 0.4
        ):
            raise ChecklistFileError(
                "This file may be a firewall configuration rather than a checklist. "
                "Upload it in the Firewall configuration field instead."
            )
        return "\n".join(lines)

    def _parse_xlsx(self, content: bytes) -> str:
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as workbook:
                shared_strings = self._shared_strings(workbook)
                sheet_name = self._first_sheet_path(workbook)
                sheet_xml = workbook.read(sheet_name)
        except (KeyError, zipfile.BadZipFile) as exc:
            raise ChecklistFileError("The uploaded .xlsx checklist could not be read.") from exc

        root = ET.fromstring(sheet_xml)
        rows: list[list[str]] = []
        for row in root.iter(self._ns("row")):
            values: list[str] = []
            for cell in row.iter(self._ns("c")):
                values.append(self._cell_value(cell, shared_strings))
            if any(value.strip() for value in values):
                rows.append(values)
        return self._rows_to_checklist(rows)

    def _shared_strings(self, workbook: zipfile.ZipFile) -> list[str]:
        try:
            root = ET.fromstring(workbook.read("xl/sharedStrings.xml"))
        except KeyError:
            return []
        strings: list[str] = []
        for item in root.iter(self._ns("si")):
            parts = [text.text or "" for text in item.iter(self._ns("t"))]
            strings.append("".join(parts))
        return strings

    def _first_sheet_path(self, workbook: zipfile.ZipFile) -> str:
        workbook_xml = ET.fromstring(workbook.read("xl/workbook.xml"))
        rels_xml = ET.fromstring(workbook.read("xl/_rels/workbook.xml.rels"))
        first_sheet = next(workbook_xml.iter(self._ns("sheet")))
        rel_id = first_sheet.attrib[self._rel_ns("id")]
        for rel in rels_xml:
            if rel.attrib.get("Id") == rel_id:
                target = rel.attrib["Target"].lstrip("/")
                if target.startswith("xl/"):
                    return target
                return f"xl/{target}"
        raise KeyError("First worksheet relationship not found.")

    def _cell_value(self, cell: ET.Element, shared_strings: list[str]) -> str:
        cell_type = cell.attrib.get("t")
        if cell_type == "inlineStr":
            return "".join(text.text or "" for text in cell.iter(self._ns("t"))).strip()

        value = cell.find(self._ns("v"))
        if value is None or value.text is None:
            return ""
        if cell_type == "s":
            index = int(value.text)
            return shared_strings[index].strip() if index < len(shared_strings) else ""
        return value.text.strip()

    def _rows_to_checklist(self, rows: list[list[str]]) -> str:
        normalized = [[cell.strip() for cell in row] for row in rows]
        normalized = [row for row in normalized if any(row)]
        if not normalized:
            return ""

        header = [cell.lower() for cell in normalized[0]]
        has_header = any(cell in header for cell in ("check", "checklist", "expected", "operator", "value"))
        body = normalized[1:] if has_header else normalized
        lines = [self._row_to_line(row, header if has_header else []) for row in body]
        result = "\n".join(line for line in lines if line)
        if body and not result:
            raise ChecklistFileError(
                "No valid checklist rows were found. Use Operator and Expected columns, "
                "with operators such as 'contains' or 'not contains'."
            )
        return result

    def _row_to_line(self, row: list[str], header: list[str]) -> str:
        if header:
            row_by_header = {header[index]: value for index, value in enumerate(row) if index < len(header)}
            operator = self._first(row_by_header, ("operator", "condition", "type"))
            expected = self._first(row_by_header, ("expected", "value", "text", "keyword", "check"))
            if expected:
                return self._format_line(operator, expected)

        non_empty = [cell for cell in row if cell]
        if len(non_empty) >= 2 and non_empty[0].lower() in {
            "contains",
            "not",
            "not contains",
            "not_contains",
        }:
            return self._format_line(non_empty[0], non_empty[1])
        return ""

    def _format_line(self, operator: str, expected: str) -> str:
        lowered = operator.lower().replace("_", " ").strip()
        if lowered in {"not", "not contains", "does not contain"}:
            return f"not: {expected}"
        return f"contains: {expected}"

    def _first(self, row_by_header: dict[str, str], names: tuple[str, ...]) -> str:
        for name in names:
            value = row_by_header.get(name, "")
            if value:
                return value
        return ""

    def _ns(self, tag: str) -> str:
        return f"{{http://schemas.openxmlformats.org/spreadsheetml/2006/main}}{tag}"

    def _rel_ns(self, tag: str) -> str:
        return f"{{http://schemas.openxmlformats.org/officeDocument/2006/relationships}}{tag}"
