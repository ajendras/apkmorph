"""Tests for PatchGenerator.

Covers prompt construction, validation, simulate_apply for all edit_types,
batch mode, rollback on rebuild failure, gallery integration, plugin dispatch
and the new prompt-fragment support.
"""

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from apkmorph.gallery import get_template_by_id
from apkmorph.models import AnalysisReport, Modification, PatchPlan
from apkmorph.patch_generator import PatchGenerator
from apkmorph.plugins import (
    get_plugin_handler,
    get_plugin_prompt_fragments,
    register_custom_patch_type,
)


@pytest.fixture
def sample_report(tmp_path: Path) -> AnalysisReport:
    decomp = tmp_path / "decompiled_test"
    decomp.mkdir()
    (decomp / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    (decomp / "smali").mkdir()
    (decomp / "res" / "values").mkdir(parents=True)
    (decomp / "res" / "values" / "strings.xml").write_text(
        '<string name="app_name">TestApp</string>', encoding="utf-8"
    )

    return AnalysisReport(
        apk_path=Path("test.apk"),
        package_name="com.example.test",
        version_name="1.0",
        version_code="1",
        min_sdk=21,
        target_sdk=34,
        decompiled_dir=decomp,
        main_activity="com.example.test.MainActivity",
        activities=["com.example.test.MainActivity"],
        services=[],
        receivers=[],
        providers=[],
        permissions=[],
        components=["com.example.test.MainActivity"],
        strings=["hello", "analytics"],
        string_resources={"app_name": "TestApp"},
        metadata={"smali_classes": 5},
        size_bytes=1024,
        runtime_observations=["observed: analytics call"],
    )


def test_plugin_registry_and_handler():
    """Verify the plugin decorator, get_plugin_handler and prompt fragments."""

    @register_custom_patch_type(
        "test_echo",
        prompt_fragment="Test plugin that simply echoes the description.",
    )
    def echo_handler(mod: Modification, decompiled_dir: Path) -> bool:
        (decompiled_dir / "echo.txt").write_text(mod.description or "ok")
        return True

    handler = get_plugin_handler("test_echo")
    assert handler is not None

    fragments = get_plugin_prompt_fragments()
    assert "test_echo" in fragments
    assert "echoes the description" in fragments

    # cleanup registry for other tests
    import apkmorph.plugins

    if "test_echo" in apkmorph.plugins._registry:  # type: ignore[attr-defined]
        del apkmorph.plugins._registry["test_echo"]  # type: ignore[attr-defined]


def test_patch_generator_from_description(sample_report: AnalysisReport):
    generator = PatchGenerator(model="phi3")  # use fast local model for CI
    plan = generator.from_description(
        "disable analytics and change app name to MyApp", sample_report
    )

    assert isinstance(plan, PatchPlan)
    assert plan.confidence > 0.5
    assert any("analytics" in m.description.lower() for m in plan.modifications)
    assert len(plan.modifications) >= 1


def test_simulate_apply_smali_xml_resource(sample_report: AnalysisReport):
    generator = PatchGenerator()
    plan = PatchPlan(
        rationale="Test plan",
        confidence=0.85,
        modifications=[
            Modification(
                edit_type="smali",
                target="Lcom/example/Test;->log()V",
                find="log",
                replacement="// logged",
                description="nop analytics call",
                confidence=0.9,
            ),
            Modification(
                edit_type="resource",
                params={"key": "app_name", "value": "MyApp"},
                description="rename app",
                confidence=0.95,
            ),
            Modification(
                edit_type="xml",
                target="res/layout/activity_main.xml",
                find='android:text="Old"',
                replacement='android:text="New"',
                description="update UI text",
                confidence=0.8,
            ),
        ],
    )

    result = generator.simulate_apply(plan, sample_report.decompiled_dir)
    assert result["applied"] == 3
    assert result["failed"] == 0
    assert "rollback" not in result  # simulate does not actually write


def test_apply_plan_with_rollback(sample_report: AnalysisReport):
    generator = PatchGenerator()

    # Force a failure on rebuild so rollback path is exercised
    plan = PatchPlan(
        rationale="will fail on rebuild",
        confidence=0.6,
        modifications=[
            Modification(
                edit_type="resource",
                params={"key": "app_name", "value": "Broken"},
                description="bad edit",
                confidence=0.7,
            )
        ],
    )

    with patch("apkmorph.patch_generator.APKBuilder") as mock_builder:
        mock_builder.return_value.rebuild_and_sign.side_effect = RuntimeError(
            "simulated rebuild failure"
        )

        result = generator.apply_plan(plan, sample_report, rebuild=True)
        assert result["applied"] > 0
        assert "rolled_back" in result
        assert result["rolled_back"] is True


def test_batch_mode(sample_report: AnalysisReport):
    generator = PatchGenerator()
    reports = [sample_report]

    with patch.object(generator, "from_description", return_value=PatchPlan(
        rationale="batch test",
        confidence=0.8,
        modifications=[],
    )):
        results = generator.batch(
            "remove ads", reports, output_dir=str(sample_report.decompiled_dir.parent)
        )
        assert len(results) == 1
        assert results[0]["package"] == "com.example.test"


def test_import_template(sample_report: AnalysisReport):
    generator = PatchGenerator()
    plan = generator.import_template("remove_ads", sample_report)

    assert isinstance(plan, PatchPlan)
    assert "ads" in plan.rationale.lower()
    assert plan.confidence > 0.0


def test_validate_plan():
    generator = PatchGenerator()
    good = PatchPlan(
        rationale="ok",
        confidence=0.9,
        modifications=[Modification(edit_type="smali", description="ok", confidence=0.8)],
    )
    assert generator.validate(good) is True

    bad = PatchPlan(
        rationale="bad",
        confidence=0.1,  # below threshold
        modifications=[],
    )
    assert generator.validate(bad) is False


def test_plugin_dispatch_in_apply(sample_report: AnalysisReport):
    """Ensure a custom plugin is dispatched by SmaliEditor."""

    @register_custom_patch_type("test_plugin", "just for testing")
    def test_plugin(mod: Modification, decompiled_dir: Path) -> bool:
        (decompiled_dir / "plugin_applied.txt").touch()
        return True

    generator = PatchGenerator()
    plan = PatchPlan(
        rationale="plugin test",
        confidence=0.9,
        modifications=[
            Modification(
                edit_type="test_plugin",
                description="run test plugin",
                params={"foo": "bar"},
                confidence=0.95,
            )
        ],
    )

    result = generator.apply_plan(plan, sample_report, rebuild=False)
    assert result["applied"] == 1
    assert (sample_report.decompiled_dir / "plugin_applied.txt").exists()

    # cleanup
    import apkmorph.plugins
    if "test_plugin" in apkmorph.plugins._registry:  # type: ignore[attr-defined]
        del apkmorph.plugins._registry["test_plugin"]  # type: ignore[attr-defined]
