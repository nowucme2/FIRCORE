"""The piece of the export a report shows as a finding's proof of concept.

A quoted line with its number proves a finding to someone who then opens the
file. A report reader does not open the file: they need to see the line where
it sits -- the ``edit "bpc_vpn"`` block it belongs to, the lines around it,
and which one is the finding. This cuts that window out of the export once, at
review time, so every report format draws the same picture and a stored review
can be re-rendered without the configuration it came from.
"""

from frr.domain.findings import Evidence, ExcerptLine

#: Lines of context shown either side of the proof line.
CONTEXT = 3
#: A rule block this short is shown whole; a longer one is cut to its first
#: lines, the proof line with its context, and its last line.
WHOLE_BLOCK = 16
#: Enclosing block headers kept above the window, innermost last.
MAX_HEADERS = 4
#: Wider lines are cut: an XML export can put a whole object on one line.
MAX_WIDTH = 160


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _clip(text: str) -> str:
    text = text.rstrip().expandtabs(4)
    return text if len(text) <= MAX_WIDTH else text[: MAX_WIDTH - 1] + "…"


class ExcerptBuilder:
    """Cuts proof windows out of one export."""

    def __init__(self, config_text: str) -> None:
        self.lines = config_text.splitlines()

    def _headers(self, first: int) -> list[int]:
        """Line numbers of the blocks enclosing line ``first`` (1-based).

        Walks upward keeping each line indented less than everything below it
        -- the ``config``/``edit`` of a FortiOS block, the ``interface`` of an
        ASA stanza, the parent element of a pretty-printed XML export. A flat
        export (every line at column 0) has no enclosing block and gets none.
        """
        if first < 1 or first > len(self.lines):
            return []
        floor = _indent(self.lines[first - 1])
        found: list[int] = []
        number = first - 1
        while number >= 1 and floor > 0 and len(found) < MAX_HEADERS:
            text = self.lines[number - 1]
            stripped = text.strip()
            if stripped and stripped.lower() not in {"next", "end", "}", "exit", "!"} and not stripped.startswith("</"):
                indent = _indent(text)
                if indent < floor:
                    found.append(number)
                    floor = indent
            number -= 1
        return sorted(found)

    def _row(self, number: int, role: str) -> ExcerptLine:
        return ExcerptLine(number=number, text=_clip(self.lines[number - 1]), role=role)

    def build(self, evidence: Evidence) -> list[ExcerptLine]:
        return self.window(evidence.raw_line_number, evidence.rule_start_line, evidence.rule_end_line)

    def window(self, proof: int | None, start: int | None = None, end: int | None = None) -> list[ExcerptLine]:
        """The excerpt around line ``proof``, inside rule block ``start``-``end``."""
        if not proof or proof > len(self.lines):
            return []
        if start and end and start <= proof <= end:
            if end - start + 1 <= WHOLE_BLOCK:
                wanted = set(range(start, end + 1))
            elif proof - start < WHOLE_BLOCK - 2:
                # The proof is the rule's declaration or near it: show the
                # head of the rule, where its zones and addresses are stated.
                wanted = set(range(start, start + WHOLE_BLOCK - 1)) | {end}
            else:
                wanted = {start, start + 1, end}
                wanted |= set(range(max(start, proof - CONTEXT), min(end, proof + CONTEXT) + 1))
        else:
            wanted = set(range(max(1, proof - CONTEXT), min(len(self.lines), proof + CONTEXT) + 1))
        headers = [number for number in self._headers(min(wanted)) if number not in wanted]
        rows: list[ExcerptLine] = []
        previous = None
        for number in sorted(set(headers) | wanted):
            if previous is not None and number != previous + 1:
                rows.append(ExcerptLine(number=0, text="⋯", role="gap"))
            role = "proof" if number == proof else ("header" if number in headers else "context")
            rows.append(self._row(number, role))
            previous = number
        return rows


def attach_excerpts(evidences: list[Evidence], config_text: str) -> None:
    """Give every evidence that quotes a line the window around that line."""
    builder: ExcerptBuilder | None = None
    for evidence in evidences:
        if evidence.raw_excerpt or not evidence.raw_line_number:
            continue
        builder = builder or ExcerptBuilder(config_text)
        evidence.raw_excerpt = builder.build(evidence)
