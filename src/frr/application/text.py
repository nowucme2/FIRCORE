"""Small text helpers shared by anything that writes report prose.

``"33 distinct finding(s) across 1 review target(s)"`` is the shape of a log
line, not of a document a client is paid to read, and it appeared 41 times in a
single real report.
"""


def plural(count: int, noun: str, plural_form: str | None = None) -> str:
    """``3 rules`` / ``1 rule``."""
    if count == 1:
        return f"1 {noun}"
    return f"{count} {plural_form or noun + 's'}"


def count_noun(count: int, noun: str, plural_form: str | None = None) -> str:
    """The noun alone, agreeing with ``count`` -- for ``{n} of {total} {noun}``."""
    return noun if count == 1 else (plural_form or noun + "s")
