"""Public entry points link stability; the engine contract states what integrators may rely on."""

import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

import kyvvu_engine

_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _ENGINE_ROOT.parent


def _linked_document(target: str, source_directory: Path) -> Path | None:
    """Resolve only links that name an existing source document exactly."""
    target = target.removeprefix(":doc:").strip("`'\" ")
    target = target[1:].split(">", 1)[0] if target.startswith("<") else target.split(" ", 1)[0]
    target = target.rstrip(".,")
    parsed = urlsplit(target)
    path = unquote(parsed.path).lstrip("/")
    if not parsed.scheme:
        base = _REPO_ROOT if parsed.path.startswith("/") else source_directory
        candidate = (base / path).resolve()
    elif parsed.netloc.lower() == "docs.kyvvu.com":
        # Published documentation mirrors docs/ paths without the .md suffix.
        candidate = (_REPO_ROOT / "docs" / f"{path.removesuffix('.md')}.md").resolve()
    else:
        return None
    if candidate is None or not candidate.is_file() or candidate.suffix != ".md":
        return None
    if not candidate.is_relative_to(_REPO_ROOT) or candidate == _ENGINE_ROOT / "README.md":
        return None
    return candidate


def _without_code(markdown: str) -> str:
    """*markdown* with fenced code blanked, offsets kept, so a ``#`` comment is not a heading."""
    return re.sub(
        r"(?ms)^ {0,3}(`{3,}|~{3,}).*?(?:^ {0,3}\1[ \t]*$|\Z)",
        lambda fence: re.sub(r"[^\n]", " ", fence.group(0)),
        markdown,
    )


def _sections(markdown: str) -> dict[str, str]:
    headings = list(re.finditer(r"^(#{1,6})\s+(.+)$", _without_code(markdown), re.MULTILINE))
    sections: dict[str, str] = {}
    for index, heading in enumerate(headings):
        end = len(markdown)
        for following in headings[index + 1:]:
            if len(following.group(1)) <= len(heading.group(1)):
                end = following.start()
                break
        sections[heading.group(2).lower()] = markdown[heading.end():end]
    return sections


def _section(sections: dict[str, str], heading_pattern: str) -> str:
    matches = [body for title, body in sections.items() if re.search(heading_pattern, title)]
    assert matches, f"guarantees need a section titled for {heading_pattern}"
    body = "\n".join(matches)
    assert len(body.split()) >= 35, f"the {heading_pattern} section needs an explanation"
    return body


@pytest.mark.monorepo
def test_public_entry_points_link_the_stability_contract() -> None:
    readme = (_ENGINE_ROOT / "README.md").read_text(encoding="utf-8")
    readme_targets = re.findall(r"\[[^]]+\]\(([^)]+)\)", readme)
    readme_documents = {
        document for target in readme_targets
        if (document := _linked_document(target, _ENGINE_ROOT)) is not None
    }

    docstring = kyvvu_engine.__doc__ or ""
    # Docstrings may use a Markdown link, a raw path, or a published URL.
    docstring_targets = re.findall(
        r"https?://[^\s)`>]+|[\w./-]+\.md(?:#[\w-]+)?|:doc:`[^`]+`",
        docstring,
    )
    docstring_documents = {
        document for target in docstring_targets
        if (document := _linked_document(target, _ENGINE_ROOT / "kyvvu_engine")) is not None
    }
    linked_from_both = readme_documents & docstring_documents
    assert linked_from_both == {_REPO_ROOT / "docs/reference/stability.md"}
    sections = _sections(next(iter(linked_from_both)).read_text(encoding="utf-8"))
    stability = _section(sections, r"interface|stability|version")
    assert "kyvvu_engine.__all__" in stability
    assert re.search(r"submodule|internal|private", stability, re.IGNORECASE)
    assert "1.0" in stability
    assert re.search(r"major|breaking", stability, re.IGNORECASE)


def test_internal_guarantees_explain_evaluation_determinism_and_threats() -> None:
    sections = _sections((_ENGINE_ROOT / "ENGINE-GUARANTEES.md").read_text(encoding="utf-8"))
    evaluation = _section(sections, r"evaluat")
    for term in ("PolicyEngine", "Behavior", "EvalContext", "polic"):
        assert term.lower() in evaluation.lower(), f"evaluation model must explain {term}"
    assert re.search(r"history|path", evaluation, re.IGNORECASE)
    assert re.search(r"allow|warn|block", evaluation, re.IGNORECASE)

    determinism = _section(sections, r"determin")
    for term in (
        "PolicyEngine", "timestamp", "wall clock", "max_clock_skew_seconds", "record()",
    ):
        assert term.lower() in determinism.lower(), f"determinism boundary must explain {term}"
    assert re.search(r"same|identical|repeat|replay", determinism, re.IGNORECASE)
    assert "action_id" in determinism or "random" in determinism.lower(), (
        "determinism boundary must distinguish engine verdicts from generated identifiers"
    )

    threat = _section(sections, r"threat")
    assert re.search(r"untrusted|malicious|adversar", threat, re.IGNORECASE)
    assert re.search(r"limit|outside|out.of.scope|cannot|does not", threat, re.IGNORECASE)
    assert re.search(r"agent|policy", threat, re.IGNORECASE)


# The engine contract is published twice: the source in the engine package and
# its public reference on docs.kyvvu.com (Kyvvu engine > Engine contract).
_CONTRACT_PAGES = {
    "source": _ENGINE_ROOT / "ENGINE-GUARANTEES.md",
    "published": _REPO_ROOT / "docs-site/content/engine/contract.md",
}

# Section 6.3 keeps the agreed contract except the [verify] item resolved
# against the code and the roadmap promise removed for the 1.0 release.
_ROADMAP_SENTENCE = " Signed, client-side chains are planned for 1.1."
_AGREED_EVENTS_TEXT = (
    (Path(__file__).parent / "data/agreed_events_you_send.md")
    .read_text(encoding="utf-8")
    .replace(_ROADMAP_SENTENCE, "")
    .replace("`KV_LOG_LOCATION`, `KV_INCIDENT_LOCATION`", "`KV_LOG_LOCATION`")  # destination visibility: hide legacy destinations
)
_VERIFY_ITEM = "`[verify: whether a failed platform batch is sent again]`"

_NUMBERED_SECTIONS = {
    1: r"what the engine does",
    2: r"concepts",
    3: r"running a governed agent",
    4: r"where policies come from",
    5: r"what evaluation returns",
    6: r"guarantees",
    7: r"threat model",
    8: r"stability",
}


def _readable(markdown: str) -> str:
    """Reader text, with presentation and the two restyled lead-ins normalised."""
    text = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", markdown)
    text = re.sub(r"(?m)^\s*>\s?", "", text)
    text = re.sub(r"(?m)^\s*[-*+]\s+", "- ", text)
    text = text.replace("**", "")
    # The public page turns these bold lead-ins into sentence introductions.
    text = text.replace("does not. It shows", "does not: it shows")
    text = text.replace("for you. The engine", "for you: the engine")
    return " ".join(text.split())


def _numbered_sections(markdown: str) -> dict[str, tuple[str, str]]:
    """Map each numbered heading (``1``, ``6.3``) to its title and body."""
    prose = _without_code(markdown)
    headings = list(re.finditer(r"^(#{1,6})\s+(\d+(?:\.\d+)*)\.?\s+(.+?)\s*$", prose, re.MULTILINE))
    every_heading = list(re.finditer(r"^(#{1,6})\s", prose, re.MULTILINE))
    sections: dict[str, tuple[str, str]] = {}
    for heading in headings:
        level = len(heading.group(1))
        end = next(
            (other.start() for other in every_heading
             if other.start() > heading.start() and len(other.group(1)) <= level),
            len(markdown),
        )
        sections[heading.group(2)] = (heading.group(3), markdown[heading.end():end])
    return sections


def _numbered(markdown: str, number: str) -> tuple[str, str]:
    """The title and body of section *number*, which the contract must have."""
    sections = _numbered_sections(markdown)
    assert number in sections, f"the contract needs a section {number}, found {sorted(sections)}"
    return sections[number]


def _contract_section(markdown: str, title: str) -> str:
    """Find a contract topic in either the numbered source or the public reference."""
    sections = _sections(markdown)
    matches = [body for heading, body in sections.items()
               if re.sub(r"^\d+(?:\.\d+)*\.?\s+", "", heading) == title.lower()]
    assert len(matches) == 1, f"the contract needs one section titled {title!r}"
    return matches[0]


@pytest.fixture(params=sorted(_CONTRACT_PAGES), ids=lambda name: f"{name} page")
def contract(request: pytest.FixtureRequest) -> str:
    return _CONTRACT_PAGES[request.param].read_text(encoding="utf-8")


def test_source_contract_is_titled_and_numbered_one_to_eight() -> None:
    contract = _CONTRACT_PAGES["source"].read_text(encoding="utf-8")
    assert re.search(r"(?m)^#\s+The engine contract\s*$", contract), "the page is titled 'The engine contract'"
    sections = _numbered_sections(contract)
    top_level = [number for number in sections if "." not in number]
    assert top_level == [str(number) for number in _NUMBERED_SECTIONS], (
        f"the contract needs sections 1 to 8 in order, found {top_level}"
    )
    for number, title_pattern in _NUMBERED_SECTIONS.items():
        title = sections[str(number)][0]
        assert re.search(title_pattern, title, re.IGNORECASE), f"section {number} is titled {title!r}"


@pytest.mark.monorepo
def test_published_contract_has_the_current_reference_structure() -> None:
    contract = _CONTRACT_PAGES["published"].read_text(encoding="utf-8")
    assert re.search(r"(?m)^# Engine contract$", contract)
    assert re.findall(r"(?m)^## (.+)$", _without_code(contract)) == [
        "What the engine does", "Where policies come from", "What evaluation returns",
        "Run the history comparison", "Guarantees", "Threat model and limits", "Stability and versioning",
    ]


def test_source_contract_summarises_running_an_agent_and_policy_sources_and_links_the_guides() -> None:
    # The tested samples live on the published page only; a second copy here would drift.
    contract = _CONTRACT_PAGES["source"].read_text(encoding="utf-8")
    summaries = {
        "3": (
            "https://docs.kyvvu.com/engine/direct-use/",
            ("PlatformClient.register_agent", "evaluate_registration", "task.start",
             "evaluate", "record", "end_task", "offline"),
        ),
        "4": (
            "https://docs.kyvvu.com/engine/settings/#policy-source",
            ("platform", "policy file", "inline", "disk cache", "GET /api/v1/policies"),
        ),
    }
    for number, (link, terms) in summaries.items():
        body = _numbered(contract, number)[1]
        assert not re.search(r"[#]\d+\b", body), f"section {number} still holds a tracker placeholder"
        assert "```" not in body, f"section {number} summarises; the samples live on the published page"
        targets = re.findall(r"\]\(([^)]+)\)", body)
        assert link in targets, f"section {number} links {link}, found {targets}"
        for term in terms:
            assert term in body, f"section {number} summary must mention {term}"
        assert 2 <= len(re.split(r"(?<=[.!?])\s+(?=[A-Z`*])", _readable(body))) <= 4, (
            f"section {number} is a short summary of two or three sentences plus the link"
        )


@pytest.mark.monorepo
def test_published_contract_walks_through_running_an_agent_and_policy_sources() -> None:
    # The walkthrough and policy source samples moved to their own reference pages.
    pages = {
        "direct-use.md": ("Register the agent", "Open a task", "Evaluate, act, record", "A blocked step", "End the task"),
        "settings.md": ("Policy source", "Fetching from the platform", "Load states"),
    }
    contract = _CONTRACT_PAGES["published"].read_text(encoding="utf-8")
    settings = _contract_section(contract, "Where policies come from")
    assert "(direct-use.md)" in contract
    assert "(settings.md#policy-source)" in settings
    for page, titles in pages.items():
        body = (_CONTRACT_PAGES["published"].parent / page).read_text(encoding="utf-8")
        for title in titles:
            assert re.search(rf"(?m)^#{{2,3}}\s+{re.escape(title)}\s*$", body), f"{page} needs '{title}'"
        assert "<!-- sample: engine/" in body, f"{page} shows its behavior through a tested sample"


@pytest.mark.monorepo
def test_contract_explains_what_the_engine_does_and_its_concepts(contract: str) -> None:
    does = _contract_section(contract, "What the engine does")
    for term in ("allow", "warn", "block", "task", "AAG"):
        assert term.lower() in does.lower(), f"the engine overview must explain {term}"
    if "2. concepts" in _sections(contract):
        concepts = _numbered(contract, "2")[1].lower()
    else:
        # The public contract introduces concepts through links rather than a glossary.
        targets = ("../concepts/tasks.md", "../concepts/behaviors.md", "../concepts/policies.md")
        for target in targets:
            assert f"]({target})" in does, f"the contract must link {target}"
        concepts = _contract_section(contract, "What evaluation returns").lower() + "\n" + "\n".join(
            (_CONTRACT_PAGES["published"].parent / target).read_text(encoding="utf-8")
            for target in targets
        ).lower()
    for term in ("agent", "task", "behavio", "kind", "verb", "properties", "input", "output", "context", "polic", "verdict"):
        assert term in concepts, f"the linked concepts must define {term}"


@pytest.mark.monorepo
def test_contract_explains_what_evaluation_returns(contract: str) -> None:
    returns = _contract_section(contract, "What evaluation returns")
    for term in ("EvalResult", "recorded_seq", "allow", "warn", "block"):
        assert term in returns, f"evaluation returns must explain {term}"
    assert re.search(r"risk[ _]score", returns), "evaluation returns must explain the risk score"
    assert re.search(r"per-policy|PolicyResult", returns), "evaluation returns must explain per-policy outcomes"


@pytest.mark.monorepo
def test_contract_guarantees_cover_determinism_task_lifecycle_and_events(contract: str) -> None:
    guarantees = _contract_section(contract, "Guarantees")
    determinism = _contract_section(guarantees, "Determinism")
    for term in ("PolicyEngine", "timestamp", "wall clock", "max_clock_skew_seconds", "record()", "action_id"):
        assert term in determinism, f"determinism boundary must explain {term}"
    assert "same verdict" in determinism
    lifecycle = _contract_section(guarantees, "Task lifecycle")
    for term in ("task.start", "TaskStateError", "task.end", "task.error", "TaskClosedError", "end_task()", "100,000"):
        assert term in lifecycle, f"task lifecycle must explain {term}"
    assert _contract_section(guarantees, "What happens to the events you send")


@pytest.mark.monorepo
def test_events_section_is_the_agreed_text_with_only_the_verify_item_resolved(contract: str) -> None:
    body = _readable(_contract_section(contract, "What happens to the events you send"))
    before, after = (_readable(part) for part in _AGREED_EVENTS_TEXT.split(_VERIFY_ITEM))
    assert body.startswith(before), "the events section must keep the agreed text up to the [verify] item word for word"
    assert body.endswith(after), "the events section must keep the agreed text after the [verify] item word for word"
    resolved = body[len(before):len(body) - len(after)].strip()
    assert resolved, "the [verify] item must be replaced by a sentence"
    assert "verify" not in resolved.lower(), "the [verify] marker must not be published"
    assert len(re.split(r"(?<=[.!?])\s+(?=[A-Z`*])", resolved)) == 1, f"one sentence replaces the item: {resolved!r}"
    # The report worker counts a failed batch and moves on; nothing re-sends it.
    assert "batch" in resolved, f"the resolved sentence answers what happens to a failed batch: {resolved!r}"
    assert re.search(r"\b(?:not|never)\b[^.]*\b(?:again|retried|resent|re-sent)\b", resolved), (
        f"the engine does not send a failed platform batch again: {resolved!r}"
    )


@pytest.mark.monorepo
def test_threat_model_states_policy_sets_are_unsigned(contract: str) -> None:
    threat = _readable(_contract_section(contract, "Threat model and limits"))
    assert re.search(r"unsigned|not signed", threat, re.IGNORECASE), "policy sets are unsigned in 1.0"
    assert re.search(r"TLS-inspecting proxy", threat), "name the TLS-inspecting proxy that can change the set"
    assert re.search(r"compromised edge", threat), "name the compromised edge that can change the set"
    assert re.search(r"(?:disk|on-disk) (?:policy )?cache", threat), "name the writable disk cache"
    assert re.search(r"undetected|without detection|not detect", threat), "say the change goes unnoticed"
    # 1.0 pages make no promises about later releases.
    assert "Ed25519" not in threat and not re.search(r"\b1\.[1-9x]\b", threat), "no roadmap promise"


@pytest.mark.monorepo
def test_stability_section_links_the_stability_policy(contract: str) -> None:
    stability = _contract_section(contract, "Stability and versioning")
    targets = re.findall(r"\]\(([^)]+)\)", stability)
    assert any("reference/stability" in target for target in targets), f"the stability section links the policy, found {targets}"


@pytest.mark.monorepo
def test_contract_carries_no_import_register(contract: str) -> None:
    assert "First-party import decisions" not in contract
    assert not re.search(r"(?m)^\|[^|\n]*\|[^|\n]*\|\s*(?:promote|move|replace)\s*\|", contract), (
        "the import decision register lives in kyvvu-engine/CONTRIBUTING.md"
    )


def test_contributing_guide_holds_the_first_party_import_register() -> None:
    contributing = (_ENGINE_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert re.search(r"(?m)^#+\s+First-party import decisions\s*$", contributing)


@pytest.mark.monorepo
def test_retired_audit_trail_disclaimer_appears_nowhere_in_engine_or_site_docs() -> None:
    retired = "not a 1.0 " + "guarantee"  # split so this file does not match itself
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--", "kyvvu-engine", "docs-site/content"],  # noqa: S607 - fixed git listing
        cwd=_REPO_ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert listed, "git must list the engine and site documentation"
    offenders = [
        path for path in listed
        if (_REPO_ROOT / path).is_file()
        and retired in (_REPO_ROOT / path).read_text(encoding="utf-8", errors="ignore")
    ]
    assert not offenders, f"the retired heading's wording survives in {offenders}"
