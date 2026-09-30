"""Map a client's test-case names onto the controls that already check them.

A client writes a checklist in their own words -- "All firewall rules must be
logged" -- and the tool already has a control that answers it. Matching the two
means the client keeps their wording and the answer comes from a real check
rather than from a substring search of the configuration.

The matching is good enough to **propose** and not good enough to **decide**.
Measured against the 89-control catalog with eleven realistic client test cases,
nine mapped correctly, but a *wrong* match scored 0.46 while two *correct* ones
scored 0.38 and 0.24 -- so no threshold separates them, and the right answer is
in the top three rather than reliably at the top. `CustomChecklistEngine` treats
an unconfirmed match as something an assessor must confirm, never as a pass.

The systematic reason the wording diverges is worth stating: a control is named
for the condition **on the device** ("Allow rule does not log"), a client writes
the requirement ("must be logged"). They are opposite polarities of the same
sentence, so the polarity words are removed from both sides before comparing.
"""

import difflib
import re
from dataclasses import dataclass

#: Words that carry obligation rather than meaning. A client writes "must be
#: configured"; the catalog does not.
_MODALS = frozenset(
    {
        "must", "should", "shall", "need", "needs", "required", "require", "ensure",
        "verify", "check", "be", "is", "are", "was", "were", "the", "a", "an", "of",
        "to", "on", "in", "at", "and", "or", "all", "any", "for", "with", "that",
        "this", "its", "their", "there", "from", "have", "has", "been",
    }
)

#: Polarity words. "No time synchronisation configured" and "NTP must be
#: configured" are the same condition stated from opposite sides.
_POLARITY = frozenset(
    {
        "no", "not", "does", "without", "never", "missing", "absent", "disabled",
        "enabled", "configured", "present", "set", "unused", "only", "allowed",
        "permitted", "restricted",
    }
)

_WORD = re.compile(r"[a-z0-9]+")
_PLACEHOLDER = re.compile(r"\{[^}]*\}")

#: A control id written into the checklist row pins the mapping outright.
CONTROL_ID = re.compile(r"FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*")


def stem(word: str) -> str:
    """Crude suffix stripping, enough to make `logged` meet `log`.

    Without it, a client's "All firewall rules must be logged" ranked the
    correct control **seventh**, behind "Duplicate rules in the rulebase".
    """
    for suffix in ("ations", "ation", "ising", "izing", "ised", "ized", "ing", "ed"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            word = word[: -len(suffix)]
            break
    else:
        # Plurals separately: stripping "es" from "rules" leaves "rul" while
        # "rule" keeps its "e", and the two then never meet.
        if word.endswith("es") and len(word) > 4 and word[-3] in "sxzhc":
            word = word[:-2]
        elif word.endswith("s") and not word.endswith("ss") and len(word) > 3:
            word = word[:-1]
    if len(word) > 3 and word[-1] == word[-2] and word[-1] not in "aeiou":
        word = word[:-1]
    # A trailing "e" survives some forms and not others -- "rule"/"rules",
    # "service"/"services" -- so it goes from all of them.
    if len(word) > 3 and word.endswith("e"):
        word = word[:-1]
    return word


def tokens(text: str) -> set[str]:
    words = _WORD.findall(_PLACEHOLDER.sub(" ", (text or "").lower()))
    return {stem(w) for w in words if w not in _MODALS and w not in _POLARITY and len(w) > 2}


@dataclass(frozen=True)
class Candidate:
    control_id: str
    title: str
    score: float


def rank(query: str, titles: dict[str, str], limit: int = 3) -> list[Candidate]:
    """The controls most likely to answer this test case, best first."""
    wanted = tokens(query)
    if not wanted:
        return []
    scored: list[Candidate] = []
    for control_id, title in titles.items():
        have = tokens(title)
        if not have:
            continue
        overlap = len(wanted & have)
        jaccard = overlap / len(wanted | have)
        # Containment rewards a short control name fully covered by a long
        # client sentence, which jaccard alone penalises for length.
        containment = overlap / min(len(wanted), len(have))
        ratio = difflib.SequenceMatcher(None, query.lower(), title.lower()).ratio()
        scored.append(
            Candidate(control_id, title, round(0.40 * jaccard + 0.40 * containment + 0.20 * ratio, 4))
        )
    scored.sort(key=lambda c: (-c.score, c.control_id))
    return [c for c in scored[:limit] if c.score > 0]


#: Below this a proposal is not worth showing: it is noise, and offering it
#: invites a consultant to confirm something arbitrary. "Wireless guest network
#: must be isolated" -- which this tool does not check at all -- reached 0.33
#: against an interface control, so the floor sits above that.
MIN_PROPOSAL_SCORE = 0.35
