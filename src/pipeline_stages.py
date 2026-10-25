"""pipeline_stages.py - the stages run_pipeline.py executes, in order.

    1 scan both targets  ->  2 mapper and estimator  ->  3 risk score (--project)  ->  4 test suite

The risk stage only prints (--no-save): outputs/risk_scores.json names the code commit, so it is written on purpose with
`python -m src.risk_pipeline`, not on every pipeline run, and it is not part of the unchanged-output check.
"""
from __future__ import annotations

PROJECT_CHOICES = ("image", "video", "both")


def build_steps(project: str = "both") -> list:
    """Return [(title, arguments for the Python interpreter)] in the order they run."""
    if project not in PROJECT_CHOICES:
        raise ValueError(f"project must be one of {PROJECT_CHOICES}, not {project!r}")
    return [
        ("1. Scan both targets (scanner + edge flags)", ["src/run_all.py"]),
        ("2. Mapper + estimator -> risk report", ["generate_risk_report.py"]),
        (f"3. Risk score (--project {project})", ["-m", "src.risk_pipeline", "--project", project, "--no-save"]),
        ("4. Test suite", ["run_tests.py"]),
    ]
