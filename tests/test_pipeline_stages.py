"""Stage order and the --project option of the pipeline."""
from unittest import mock

import pytest

import run_pipeline
from src.pipeline_stages import PROJECT_CHOICES, build_steps


def test_stages_run_in_order_scan_mapper_risk_tests():
    titles = [title for title, _ in build_steps("both")]
    assert [t[:2] for t in titles] == ["1.", "2.", "3.", "4."]
    assert "Scan" in titles[0] and "Mapper" in titles[1] and "Risk" in titles[2] and "Test" in titles[3]


def test_the_risk_stage_comes_after_the_scan_and_before_the_tests():
    args = [a for _, a in build_steps("both")]
    scan, risk, tests = args.index(["src/run_all.py"]), next(i for i, a in enumerate(args) if "src.risk_pipeline" in a), \
        args.index(["run_tests.py"])
    assert scan < risk < tests


@pytest.mark.parametrize("project", PROJECT_CHOICES)
def test_the_project_option_reaches_the_risk_stage(project):
    risk = next(a for _, a in build_steps(project) if "src.risk_pipeline" in a)
    assert risk[risk.index("--project") + 1] == project and "--no-save" in risk


def test_the_default_is_both():
    assert next(a for _, a in build_steps() if "src.risk_pipeline" in a)[3] == "both"


def test_an_unknown_project_is_rejected():
    with pytest.raises(ValueError):
        build_steps("audio")


def test_choices_are_image_video_both():
    assert PROJECT_CHOICES == ("image", "video", "both")


# ----------------------------------------------------------------------------- run_pipeline.py itself
def _run_main(argv):
    calls = []

    def fake_run(command, cwd=None):
        calls.append(command[1:])
        return mock.Mock(returncode=0)

    with mock.patch.object(run_pipeline, "TARGETS", []), mock.patch.object(run_pipeline, "OUTPUTS", []), \
            mock.patch.object(run_pipeline.subprocess, "run", side_effect=fake_run):
        code = run_pipeline.main(argv)
    return code, calls


def test_run_pipeline_runs_the_four_stages_in_order():
    code, calls = _run_main([])
    assert code == 0 and len(calls) == 4
    assert calls[0] == ["src/run_all.py"] and calls[1] == ["generate_risk_report.py"] and calls[3] == ["run_tests.py"]
    assert "src.risk_pipeline" in calls[2]


@pytest.mark.parametrize("project", ["image", "video", "both"])
def test_run_pipeline_passes_the_project_option(project):
    _, calls = _run_main(["--project", project])
    assert calls[2][calls[2].index("--project") + 1] == project


def test_run_pipeline_stops_at_the_first_failing_stage():
    seen = []

    def failing(command, cwd=None):
        seen.append(command[1:])
        return mock.Mock(returncode=1)

    with mock.patch.object(run_pipeline, "TARGETS", []), mock.patch.object(run_pipeline, "OUTPUTS", []), \
            mock.patch.object(run_pipeline.subprocess, "run", side_effect=failing):
        assert run_pipeline.main([]) == 1
    assert len(seen) == 1
