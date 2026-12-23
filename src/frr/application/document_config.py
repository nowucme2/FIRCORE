"""Read a device configuration out of a Word or PDF document.

Clients send configurations inside documents: a "policy report" PDF whose annex
is the running configuration, or a Word file with `show run` pasted into it.
One FTD arrived as a 40-page PDF -- report tables first, the running
configuration in an annex -- and was extracted by hand before it could be
scanned. This module does that extraction:

* reads the text in document order (Word paragraphs and table cells; PDF lines
  with their position on the page);
* drops what the document added: page headers and footers repeated on every
  page, page numbers, table-of-contents leaders;
* rejoins configuration lines the PDF wrapped at the page edge -- including a
  break inside a word (``object-`` / ``group``) -- using where the line ends on
  the page, so ``access-list ... object-group |acDestNwg-268435460`` is one
  statement again;
* keeps only the longest run of configuration-like lines, so the report prose
  and tables around the configuration are not parsed as configuration.

The result is plain configuration text plus a record of what was done, which
the review keeps so a reader can see the scan was made from an extracted copy.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from pathlib import Path

DOCUMENT_SUFFIXES = {".docx", ".pdf"}

#: A configuration shorter than this is not worth a scan; the document most
#: likely holds a description of a configuration, not the configuration.
MIN_CONFIG_LINES = 5
#: ... of which this many must be recognised device statements, so five
#: lowercase table cells are not taken for a configuration.
MIN_STATEMENTS = 3
#: Prose or table lines tolerated inside a configuration run before it ends
#: (a stray caption, a page's leftover table cell).
MAX_GAP = 6


class DocumentExtractionError(ValueError):
    """The document holds no configuration the tool can extract."""


@dataclass
class DocumentExtraction:
    source_name: str
    source_kind: str  # "word" | "pdf"
    config_text: str
    pages: int = 0
    document_lines: int = 0
    config_lines: int = 0
    first_location: str = ""
    last_location: str = ""
    removed_headers: list[str] = field(default_factory=list)
    rejoined_lines: int = 0
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        where = f" ({self.first_location} to {self.last_location})" if self.first_location else ""
        parts = [
            f"Configuration extracted from the {'Word' if self.source_kind == 'word' else 'PDF'} "
            f"document {self.source_name}: {self.config_lines} configuration lines{where} out of "
            f"{self.document_lines} lines of document text."
        ]
        if self.removed_headers:
            parts.append(
                f"Removed {len(self.removed_headers)} repeated page header/footer "
                f"line{'s' if len(self.removed_headers) != 1 else ''} "
                f"({', '.join(repr(item) for item in self.removed_headers[:3])})."
            )
        if self.rejoined_lines:
            parts.append(
                f"Rejoined {self.rejoined_lines} configuration line"
                f"{'s' if self.rejoined_lines != 1 else ''} the PDF had wrapped at the page edge."
            )
        parts.extend(self.notes)
        parts.append("Line numbers in this review refer to the extracted configuration file.")
        return " ".join(parts)

    def as_dict(self) -> dict:
        return {
            "source_name": self.source_name,
            "source_kind": self.source_kind,
            "pages": self.pages,
            "document_lines": self.document_lines,
            "config_lines": self.config_lines,
            "first_location": self.first_location,
            "last_location": self.last_location,
            "removed_headers": self.removed_headers,
            "rejoined_lines": self.rejoined_lines,
            "notes": self.notes,
            "summary": self.summary(),
        }


@dataclass
class _Line:
    text: str
    where: str  # "page 34" / "paragraph 120" / "table 3"
    page: int = 0
    #: Right edge of the line on the page (PDF), and the page's text right edge.
    right: float = 0.0
    page_right: float = 0.0
    char_width: float = 0.0


def is_document(filename: str | None) -> bool:
    return Path(filename or "").suffix.lower() in DOCUMENT_SUFFIXES


def extract_config(filename: str, content: bytes) -> DocumentExtraction:
    suffix = Path(filename).suffix.lower()
    if suffix == ".docx":
        lines, pages, kind = _word_lines(content), 0, "word"
    elif suffix == ".pdf":
        lines, pages = _pdf_lines(content)
        kind = "pdf"
    else:
        raise DocumentExtractionError(f"{filename} is not a Word (.docx) or PDF document")
    document_lines = len(lines)
    removed: list[str] = []
    if kind == "pdf":
        lines, removed = _drop_page_furniture(lines, pages)
    rejoined = 0
    if kind == "pdf":
        lines, rejoined = _rejoin_wrapped(lines)
    # The configuration follows the heading that introduces it ("Annex -
    # Running Configuration"). Starting the search at a heading keeps report
    # tables before it out; of several headings, the one followed by the
    # largest configuration wins, so a "show run" inside the configuration
    # cannot cut it short. A document without such a heading is searched whole.
    start, end = _config_region(lines)
    best = -1
    for anchor in _anchors(lines):
        first, last = _config_region(lines[anchor:])
        if last - first + 1 >= MIN_CONFIG_LINES and last - first > best:
            best = last - first
            start, end = first + anchor, last + anchor
    statements = sum(1 for line in lines[start : end + 1] if _STATEMENT_START.match(line.text))
    if end - start + 1 < MIN_CONFIG_LINES or statements < MIN_STATEMENTS:
        raise DocumentExtractionError(
            f"No device configuration was found in {filename}. The document holds "
            f"{document_lines} lines of text, but no run of configuration lines a device would "
            "produce. If the configuration is an image or a scanned page, it cannot "
            "be read; export the configuration as text from the device instead."
        )
    kept = lines[start : end + 1]
    text = "\n".join(line.text.rstrip() for line in kept) + "\n"
    extraction = DocumentExtraction(
        source_name=Path(filename).name,
        source_kind=kind,
        config_text=text,
        pages=pages,
        document_lines=document_lines,
        config_lines=len(kept),
        first_location=kept[0].where,
        last_location=kept[-1].where,
        removed_headers=removed,
        rejoined_lines=rejoined,
    )
    if kind == "word" and len(kept) < document_lines * 0.2:
        extraction.notes.append("Most of the document is report text, which was left out.")
    return extraction


# -- reading ---------------------------------------------------------------------


def _word_lines(content: bytes) -> list[_Line]:
    from docx import Document
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    try:
        document = Document(io.BytesIO(content))
    except Exception as error:  # a .doc renamed, or a damaged file
        raise DocumentExtractionError(
            "The Word document could not be opened. Save it as .docx (Word 2007 or later) and upload again."
        ) from error
    lines: list[_Line] = []
    paragraph_no = 0
    table_no = 0
    body = document.element.body
    for child in body.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            paragraph_no += 1
            text = Paragraph(child, document).text
            for part in text.replace("\r", "\n").split("\n"):
                lines.append(_Line(part.replace("\t", "    "), f"paragraph {paragraph_no}"))
        elif tag == "tbl":
            table_no += 1
            table = Table(child, document)
            for row in table.rows:
                seen = set()
                for cell in row.cells:
                    if id(cell._tc) in seen:  # merged cells repeat
                        continue
                    seen.add(id(cell._tc))
                    for paragraph in cell.paragraphs:
                        for part in paragraph.text.replace("\r", "\n").split("\n"):
                            lines.append(_Line(part.replace("\t", "    "), f"table {table_no}"))
    return lines


def _pdf_lines(content: bytes) -> tuple[list[_Line], int]:
    try:
        import pymupdf
    except ImportError:  # pragma: no cover - older PyMuPDF
        import fitz as pymupdf  # type: ignore
    try:
        document = pymupdf.open(stream=content, filetype="pdf")
    except Exception as error:
        raise DocumentExtractionError("The PDF could not be opened; it may be damaged or password protected.") from error
    lines: list[_Line] = []
    for number, page in enumerate(document, start=1):
        page_lines: list[_Line] = []
        for block in page.get_text("dict").get("blocks", []):
            for line in block.get("lines", []):
                spans = line.get("spans", [])
                text = "".join(span.get("text", "") for span in spans)
                if not text.strip():
                    continue
                sizes = [span.get("size", 0) for span in spans if span.get("text", "").strip()]
                width = (line["bbox"][2] - line["bbox"][0]) / max(len(text), 1)
                page_lines.append(
                    _Line(
                        text=text,
                        where=f"page {number}",
                        page=number,
                        right=line["bbox"][2],
                        char_width=width if sizes else 0.0,
                    )
                )
        right_edge = max((item.right for item in page_lines), default=0.0)
        for item in page_lines:
            item.page_right = right_edge
        lines.extend(page_lines)
    pages = document.page_count
    document.close()
    return lines, pages


# -- cleaning --------------------------------------------------------------------

_PAGE_NUMBER = re.compile(r"^\s*(page\s+)?\d+(\s*(of|/)\s*\d+)?\s*$", re.IGNORECASE)
_TOC_LEADER = re.compile(r"\.{6,}")


def _drop_page_furniture(lines: list[_Line], pages: int) -> tuple[list[_Line], list[str]]:
    """Lines repeated on most pages (company name, document version) and bare page numbers."""
    per_page: dict[str, set[int]] = {}
    for line in lines:
        key = line.text.strip()
        if key:
            per_page.setdefault(key, set()).add(line.page)
    threshold = max(3, int(pages * 0.3))
    furniture = {
        key
        for key, seen in per_page.items()
        if len(seen) >= threshold and not _looks_like_config(key) and len(key) < 80
    }
    kept = [
        line
        for line in lines
        if line.text.strip() not in furniture and not _PAGE_NUMBER.match(line.text)
    ]
    return kept, sorted(furniture)


#: Statements that start a new configuration line; a wrapped tail never does.
_STATEMENT_START = re.compile(
    r"^\s*(!|#|:|<|\}|\{|interface(?![\w-])|access-list(?![\w-])|object(?![\w-])|object-group(?![\w-])|hostname(?![\w-])|"
    r"ip(?![\w-])|ipv6(?![\w-])|no(?![\w-])|router(?![\w-])|route(?![\w-])|set(?![\w-])|unset(?![\w-])|config(?![\w-])|edit(?![\w-])|next(?![\w-])|end(?![\w-])|"
    r"network-object(?![\w-])|service-object(?![\w-])|port-object(?![\w-])|group-object(?![\w-])|nat(?![\w-])|snmp-server(?![\w-])|"
    r"logging(?![\w-])|ntp(?![\w-])|aaa(?![\w-])|aaa-server(?![\w-])|username(?![\w-])|crypto(?![\w-])|tunnel-group(?![\w-])|group-policy(?![\w-])|"
    r"class-map(?![\w-])|policy-map(?![\w-])|class(?![\w-])|line(?![\w-])|vlan(?![\w-])|description(?![\w-])|nameif(?![\w-])|"
    r"security-level(?![\w-])|shutdown(?![\w-])|switchport(?![\w-])|spanning-tree(?![\w-])|banner(?![\w-])|service(?![\w-])|http(?![\w-])|"
    r"ssh(?![\w-])|telnet(?![\w-])|timeout(?![\w-])|failover(?![\w-])|access-group(?![\w-])|exit(?![\w-])|permit(?![\w-])|deny(?![\w-])|remark(?![\w-])|"
    r"host(?![\w-])|subnet(?![\w-])|range(?![\w-])|fqdn(?![\w-])|feature(?![\w-])|version(?![\w-])|boot(?![\w-])|enable(?![\w-])|match(?![\w-])|"
    r"mtu(?![\w-])|icmp(?![\w-])|arp(?![\w-])|pager(?![\w-])|names(?![\w-])|dns(?![\w-])|dhcpd(?![\w-])|dhcprelay(?![\w-])|ftp(?![\w-])|ngips(?![\w-])|"
    r"user-identity(?![\w-])|threat-detection(?![\w-])|console(?![\w-])|same-security-traffic(?![\w-])|monitor-interface(?![\w-])|"
    r"asdm(?![\w-])|sysopt(?![\w-])|webvpn(?![\w-])|dynamic-access-policy-record(?![\w-])|prompt(?![\w-])|call-home(?![\w-])|"
    r"profile(?![\w-])|license(?![\w-])|cts(?![\w-])|flow-export(?![\w-])|ssl(?![\w-])|vpn(?![\w-])|clock(?![\w-])|"
    r"pass(?![\w-])|block(?![\w-])|snmpv3(?![\w-])|snmp-agent(?![\w-])|tacacs-server(?![\w-])|radius-server(?![\w-])|access-rule(?![\w-])|"
    r"access-control-rule(?![\w-])|local-user(?![\w-])|user(?![\w-])|sysname(?![\w-])|"
    r"mac-address(?![\w-])|service-module(?![\w-])|password(?![\w-])|domain-name(?![\w-])|community(?![\w-])|"
    r"Cryptochecksum:|(ASA|PIX|FWSM|NGFW|FTD) Version(?![\w-])|Building configuration|Current configuration|"
    r";|\d+\s+(permit|deny|remark|seq)(?![\w-])|[a-zA-Z0-9_.-]+[#>]\s)"
    # Case matters: device keywords are lowercase, so "End of report" is prose.
)


def _rejoin_wrapped(lines: list[_Line]) -> tuple[list[_Line], int]:
    """Join a line the PDF wrapped at the page width with its continuation.

    Text wraps when the next word does not fit in what is left of the line. So
    a line was wrapped exactly when the first word of the line after it is
    wider than the space between the line's end and the right margin; a line
    that ended with room to spare was a line of its own, whatever word starts
    the next one. This holds for any vendor's syntax, with no keyword list.
    A break inside a word (``object-`` / ``group``) fits the same test.
    """
    margin = _right_margins(lines)
    out: list[_Line] = []
    joined = 0
    for line in lines:
        previous = out[-1] if out else None
        if previous is not None and _continues(previous, line, margin.get(previous.page, 0.0)):
            head = previous.text.rstrip()
            # A break inside a word leaves no space before it ("object-" + "group").
            if (head.endswith("-") and not previous.text.endswith(" ") and not head.endswith(" -")) or _split_token(
                previous, margin.get(previous.page, 0.0)
            ):
                previous.text = head + line.text.strip()
            else:
                previous.text = head + " " + line.text.strip()
            previous.right = line.right
            joined += 1
            continue
        out.append(line)
    out, more = _complete_unfinished_rules(out)
    return out, joined + more


def _right_margins(lines: list[_Line]) -> dict[int, float]:
    """The right margin of each page: where its longest line ends.

    Pages differ (a landscape table page is wider than the configuration
    annex), so each page has its own. On a page with no wrapped line the
    longest line ends at this margin too; the statement check in
    ``_continues`` keeps it from swallowing the command after it.
    """
    per_page: dict[int, float] = {}
    for line in lines:
        per_page[line.page] = max(per_page.get(line.page, 0.0), line.right)
    return per_page


def _split_token(previous: _Line, margin: float) -> bool:
    """A token longer than the line (a password hash) is cut at the margin
    itself, with no space: the line is full to within a character."""
    last = previous.text.rstrip().split()[-1] if previous.text.strip() else ""
    return (
        not previous.text.endswith(" ")
        and len(last) >= 30
        and margin - previous.right < previous.char_width
    )


def _continues(previous: _Line, line: _Line, margin: float) -> bool:
    if not margin or not previous.char_width or line.page != previous.page:
        return False
    text = line.text
    if not text.strip() or text.startswith((" ", "\t")):
        return False  # indented: a sub-command, never a wrapped tail
    if not _looks_like_config(previous.text) or _STATEMENT_START.match(text):
        return False
    first_word = text.split()[0]
    room = margin - previous.right
    # The next word would have fitted (with its space) had the line not ended.
    return room < previous.char_width * (len(first_word) + 1.5)


_ADVANCED_ACE = re.compile(r"^access-list\s+\S+\s+advanced\s+(permit|deny|trust)\b", re.IGNORECASE)
_RULE_ID = re.compile(r"\brule-id\s+\d+")


def _complete_unfinished_rules(lines: list[_Line]) -> tuple[list[_Line], int]:
    """Join an FTD rule line the PDF broke just before a keyword.

    A wrap before ``object host_...`` leaves a continuation that starts like a
    statement, so the length rule cannot tell it apart. On an FTD export every
    ``access-list ... advanced`` line ends with ``rule-id N``; where nearly all
    of them do, one without it is unfinished, and the next line is its tail.
    """
    aces = [line for line in lines if _ADVANCED_ACE.match(line.text.strip())]
    # The export numbers its rules when about as many "rule-id N" appear as
    # rule lines start -- counted anywhere, as the wrap may have moved them.
    ids = sum(1 for line in lines if _RULE_ID.search(line.text))
    if len(aces) < 5 or ids < 0.75 * len(aces):
        return lines, 0
    out: list[_Line] = []
    joined = 0
    for line in lines:
        previous = out[-1] if out else None
        if (
            previous is not None
            and _ADVANCED_ACE.match(previous.text.strip())
            and not _RULE_ID.search(previous.text)
            and line.text.strip()
            and not _ADVANCED_ACE.match(line.text.strip())
            and not line.text.strip().startswith(("access-list", "!"))
        ):
            head = previous.text.rstrip()
            glue = "" if head.endswith("-") else " "
            previous.text = head + glue + line.text.strip()
            joined += 1
            continue
        out.append(line)
    return out, joined


# -- finding the configuration ---------------------------------------------------

_PROSE_END = re.compile(r"[a-z]{3,}[.?]\s*$")


def _looks_like_config(text: str) -> bool:
    """A line a device would emit, as opposed to report prose or a table caption."""
    stripped = text.strip()
    if not stripped:
        return False
    if _TOC_LEADER.search(stripped):
        return False
    if _STATEMENT_START.match(stripped):
        return True
    words = stripped.split()
    # A lone word that is no command is a table cell ("any", "tcp_6443").
    if len(words) == 1 and stripped[0] not in "!#:<{}|" and "=" not in stripped:
        return False
    # Report prose: a capitalised sentence of several words ending with a full stop.
    if len(words) >= 6 and stripped[0].isupper() and _PROSE_END.search(stripped):
        return False
    # Configuration is lowercase keywords (CLI), tags (XML) or key=value (exports).
    first = words[0]
    if first[0].islower() or first[0] in "!#:<{}|-\"'" or "=" in first:
        return True
    # Indented sub-commands keep a lowercase keyword (or a sequence number,
    # "   10 deny ip ...") after the indent.
    if text[:1] in " \t" and (stripped[:1].islower() or stripped[:1].isdigit()):
        return True
    # A numbered entry: "10 permit tcp any any eq 443".
    return stripped[:1].isdigit() and len(words) > 1 and words[1][:1].islower()


#: A heading that introduces the configuration ("Annex - Running Configuration").
_ANCHOR = re.compile(r"running[- ]config(uration)?|show run|sh run|startup[- ]config|configuration (export|backup)", re.IGNORECASE)


def _anchors(lines: list[_Line]) -> list[int]:
    """Positions of headings that introduce the configuration, latest first
    (equal regions then favour the later heading)."""
    found = []
    for index, line in enumerate(lines):
        text = line.text.strip()
        if _ANCHOR.search(text) and not _TOC_LEADER.search(text) and len(text) < 120:
            found.append(index)
    return list(reversed(found))


def _config_region(lines: list[_Line]) -> tuple[int, int]:
    """The longest run of configuration lines, tolerating short gaps."""
    best = (0, -1, 0)  # start, end, config lines
    start = None
    last_config = -1
    count = 0
    gap = 0
    for index, line in enumerate(lines):
        if not line.text.strip():
            continue
        if _looks_like_config(line.text):
            if start is None:
                start, count = index, 0
            count += 1
            last_config = index
            gap = 0
            continue
        if start is not None:
            gap += 1
            if gap > MAX_GAP:
                if count > best[2]:
                    best = (start, last_config, count)
                start, count, gap = None, 0, 0
    if start is not None and count > best[2]:
        best = (start, last_config, count)
    return best[0], best[1]

