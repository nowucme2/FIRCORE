class ApplicationGuide:
    """Authoritative, deterministic help for the FRR user interface and workflows."""

    TOPICS = {
        "relationships": (
            "Relationships is split in two. The Network map is its own page in the left menu: the "
            "firewall, zones, interfaces, routers, VPN peers and the internet, with Can A reach B? traced "
            "on the map (which security policy decides, NAT and route). Rule review is a tab in Results "
            "with one button per check: Shadowed rules and Allow vs block conflicts (each pair explained, "
            "both rules side by side, and what to do), NAT issues, Unused and missing objects (with where "
            "an object is used) and Credentials at risk. Everything comes from the exported configuration; "
            "a missing link means the export did not provide enough evidence, it does not prove that no "
            "connection exists."
        ),
        "rescan": (
            "Rescan is a remediation-verification workflow. First choose an original scan from history, then "
            "upload the newer configuration and run vulnerability verification. FICORE checks only finding IDs "
            "recorded in the original scan and marks each one RESOLVED or STILL PRESENT. Findings discovered "
            "only in the newer file are intentionally excluded. The rescan is stored with a link to its "
            "original scan. The Rescan tab also provides HTML, DOCX and PDF final comparison reports."
        ),
        "reports": (
            "For a normal scan, use the HTML, DOCX or PDF buttons in the Upload/Results workflow. For a rescan, "
            "open the Rescan tab and use Final rescan comparison report. That report compares the first scan "
            "with the latest selected rescan, listing original findings, resolved findings and findings still "
            "present. Generated reports are also saved under Stored files."
        ),
        "upload": (
            "Use Upload for a new baseline assessment: choose or paste a firewall configuration, optionally "
            "supply a custom checklist and review name, then select Run review. This creates a new original "
            "scan; do not use Upload when the intent is to verify remediation against an earlier scan."
        ),
        "results": (
            "Results contains the active deterministic assessment. Findings shows security issues and evidence; "
            "Inventory shows extracted devices and configuration objects; Coverage shows what FICORE could and "
            "could not assess; Checklist shows custom checks; Compliance shows mapped controls; Relationships "
            "shows policy traffic links; Assistant explains these authoritative results without changing them."
        ),
        "stored": (
            "Stored files contains review history, uploaded configurations and generated reports. Load a review "
            "to inspect its results, or download stored files and reports. Original scans and rescans are labeled "
            "separately; each rescan retains its original-scan ID."
        ),
        "knowledge": (
            "Knowledge Admin manages approved benchmark and vulnerability sources. Scanning or downloading a "
            "source does not automatically activate it: content remains subject to the configured review and "
            "approval workflow before it can affect deterministic assessments."
        ),
    }

    def answer(self, question: str) -> str | None:
        text = question.lower().strip()
        if not text:
            return None
        if any(term in text for term in ("relationship tab", "relationships tab", "how to read relationship", "traffic link")):
            return self.TOPICS["relationships"]
        if any(term in text for term in ("rescan", "re-scan", "scan again", "resolved", "still present")):
            return self.TOPICS["rescan"]
        if any(term in text for term in ("final report", "download report", "pdf report", "docx report", "html report")):
            return self.TOPICS["reports"]
        if any(term in text for term in ("upload tab", "new scan", "first scan", "run review")):
            return self.TOPICS["upload"]
        if any(term in text for term in ("results tab", "finding tab", "inventory tab", "coverage tab", "checklist tab", "compliance tab")):
            return self.TOPICS["results"]
        if any(term in text for term in ("stored files", "review history", "stored tab")):
            return self.TOPICS["stored"]
        if any(term in text for term in ("knowledge admin", "knowledge tab", "benchmark download")):
            return self.TOPICS["knowledge"]
        if any(term in text for term in ("how to use frr", "application guide", "user guide", "man page", "help with frr")):
            return "FICORE application guide:\n" + "\n".join(
                f"- {name.title()}: {content}" for name, content in self.TOPICS.items()
            )
        return None
