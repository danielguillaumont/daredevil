"""``daredevil export sigma``: validate every detection's Sigma rules with pySigma and export them.

Each ``detections/DD-XXX-*/sigma.yml`` is parsed by pySigma (syntax, modifiers, condition) and
checked by pySigma's validators. Two validators are swapped out (ADR 0010):

* ``attacktag`` downloads the full ATT&CK bundle; ``detections validate`` already checks tags
  against the offline snapshot.
* ``d3_fendtag`` downloads MITRE D3FEND data on first use, which breaks offline and
  sandboxed runs. No Daredevil rule carries a ``d3fend.`` tag; ``detections validate``
  refuses one (``registry.D3FEND_TAG``), so the check is kept without the download.
* ``filename_length`` / ``duplicate_filename`` judge the repository file name, which is always
  ``sigma.yml``; exported files are named ``DD-XXX-<slug>.yml``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.core import validators

from daredevil.detections.registry import Detection

SKIPPED_VALIDATORS = frozenset({"attacktag", "d3_fendtag", "filename_length", "duplicate_filename"})


@dataclass
class SigmaReport:
    exported: list[Path] = field(default_factory=list)
    rules: int = 0
    problems: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # detections without a Sigma rule


def validator() -> SigmaValidator:
    chosen = [cls for name, cls in validators.items() if name not in SKIPPED_VALIDATORS]
    return SigmaValidator(chosen)


def check_rule_text(text: str, label: str) -> tuple[int, list[str]]:
    """(number of rules, problems) for one Sigma YAML file."""
    try:
        collection = SigmaCollection.from_yaml(text, collect_errors=True)
    except (SigmaError, yaml.YAMLError) as exc:
        return 0, [f"{label}: {exc}"]
    problems: list[str] = []
    rule_errors: set[str] = set()
    for rule in collection.rules:
        title = getattr(rule, "title", "?")
        for err in rule.errors:
            rule_errors.add(str(err))
            problems.append(f"{label} ({title}): {err}")
    # Collection-level errors repeat the rule errors; keep only the ones that don't.
    problems.extend(f"{label}: {err}" for err in collection.errors if str(err) not in rule_errors)
    # Validators assume a parsed detection; rules with parse errors were reported above.
    plain_rules = (r for r in collection.rules if isinstance(r, SigmaRule) and not r.errors)
    issues = validator().validate_rules(plain_rules)
    for issue in issues:
        titles = ", ".join(getattr(r, "title", "?") for r in issue.rules)
        problems.append(f"{label} ({titles}): {type(issue).__name__}: {issue.description}")
    return len(collection.rules), problems


def export(
    detections: Sequence[Detection], out: Path | None, *, check_only: bool = False
) -> SigmaReport:
    report = SigmaReport()
    for det in detections:
        name = det.queries.sigma
        if not name:
            report.skipped.append(det.id)
            continue
        source = det.path(name)
        text = source.read_text(encoding="utf-8")
        count, problems = check_rule_text(text, f"{det.id}/{name}")
        report.rules += count
        report.problems.extend(problems)
        if check_only or out is None or problems:
            continue
        out.mkdir(parents=True, exist_ok=True)
        target = out / f"{det.folder.name}.yml"
        target.write_text(text, encoding="utf-8", newline="\n")
        report.exported.append(target)
    return report
