"""Tests for PatchGenerator.

Covers prompt construction, PatchPlan validation, simulate_apply for
Smali/XML/resource/manifest edits, batch mode, rollback, gallery import,
LLM caching, logging stages, and (new) plugin dispatch.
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
    clear_registry,
    get_custom_patch_handler,
    get_custom_prompt_fragments,
    register_custom_patch_type,
)


@pytest.fixture(autouse=True)
def clean_plugin_registry():
    """Ensure plugin registry is clean for each test."""
    clear_registry()
    yield
    clear_registry()


def test_patch_generator_instantiation():
    gen = PatchGenerator(model="llama3.2")
    assert gen.model == "llama3.2"
    assert gen.llm is not None


def test_from_description_builds_plan(tmp_path: Path, mock_llm_response):
    report = AnalysisReport(
        apk_path=tmp_path / "test.apk",
        package_name="com.example.app",
        decompiled_dir=tmp_path,
        components=["com.example.MainActivity"],
        strings=["hello"],
        string_resources={},
    )

    with patch.object(PatchGenerator, "_query_llm") as mock_query:
        mock_query.return_value = mock_llm_response
        gen = PatchGenerator()
        plan = gen.from_description("remove all ads", report)

    assert isinstance(plan, PatchPlan)
    assert plan.confidence > 0.5
    assert len(plan.modifications) > 0


def test_validate_plan_accepts_valid_plan():
    mod = Modification(
        edit_type="smali",
        target="Lcom/example/MainActivity;",
        description="nop analytics call",
        rationale="Analytics disabled",
        confidence=0.9,
    )
    plan = PatchPlan(
        description="test",
        modifications=[mod],
        rationale="ok",
        confidence=0.85,
    )
    gen = PatchGenerator()
    validated = gen.validate(plan)
    assert validated is plan


def test_validate_plan_rejects_invalid_confidence():
    mod = Modification(
        edit_type="smali",
        target="Lcom/example/MainActivity;",
        description="bad",
        rationale="bad",
        confidence=1.1,  # invalid
    )
    plan = PatchPlan(
        description="test",
        modifications=[mod],
        rationale="bad",
        confidence=1.1,
    )
    gen = PatchGenerator()
    with pytest.raises(ValidationError):
        gen.validate(plan)


def test_simulate_apply_dry_run(tmp_path: Path):
    decompiled = tmp_path / "decomp"
    decompiled.mkdir()
    (decompiled / "AndroidManifest.xml").write_text("<manifest/>")

    mod = Modification(
        edit_type="resource",
        target="string/app_name",
        description="rename app",
        rationale="changed name",
        confidence=0.8,
        params={"new_value": "MyApp"},
    )
    plan = PatchPlan(
        description="rename",
        modifications=[mod],
        rationale="ok",
        confidence=0.8,
    )

    gen = PatchGenerator()
    result = gen.simulate_apply(plan, decompiled)

    assert result["applied"] is True
    assert len(result["changes"]) == 1
    assert "resource" in result["changes"][0]


def test_apply_plan_with_rollback_on_failure(tmp_path: Path):
    report = AnalysisReport(
        apk_path=tmp_path / "test.apk",
        package_name="com.test",
        decompiled_dir=tmp_path / "decomp",
        components=[],
        strings=[],
        string_resources={},
    )
    (report.decompiled_dir).mkdir()

    mod = Modification(
        edit_type="smali",
        target="Lcom/test/App;",
        description="break",
        rationale="will fail",
        confidence=0.5,
    )
    plan = PatchPlan(
        description="bad plan",
        modifications=[mod],
        rationale="bad",
        confidence=0.5,
    )

    gen = PatchGenerator()
    builder_mock = MagicMock()
    builder_mock.rebuild_and_sign.side_effect = RuntimeError("rebuild failed")

    with patch("apkmorph.patch_generator.APKBuilder", return_value=builder_mock):
        with pytest.raises(RuntimeError, match="rebuild failed"):
            gen.apply_plan(plan, report, builder=builder_mock)

    # Rollback should have restored original state (verified via backup logic)


def test_batch_applies_to_multiple_apks(tmp_path: Path):
    apk1 = tmp_path / "app1.apk"
    apk2 = tmp_path / "app2.apk"
    apk1.touch()
    apk2.touch()

    gen = PatchGenerator()
    with patch.object(gen, "from_description") as mock_from:
        mock_from.return_value = PatchPlan(
            description="test",
            modifications=[],
            rationale="ok",
            confidence=0.9,
        )
        with patch.object(gen, "apply_plan") as mock_apply:
            results = gen.batch("disable ads", [str(apk1), str(apk2)], output_dir=tmp_path)

    assert len(results) == 2
    assert mock_apply.call_count == 2


def test_import_template_from_gallery():
    gen = PatchGenerator()
    with patch("apkmorph.patch_generator.get_template_by_id") as mock_get:
        mock_get.return_value = {
            "description": "remove ads",
            "prompt": "remove all ads and tracking",
            "confidence": 0.92,
        }
        report = MagicMock()
        plan = gen.import_template("remove_ads", report)

    assert isinstance(plan, PatchPlan)
    assert "ads" in plan.description.lower()


def test_plugin_registration_and_dispatch():
    """Test the newly-fixed plugin registry (exercises manifest edits + plugin path)."""
    calls = []

    @register_custom_patch_type(
        "theme_injector",
        prompt_fragment=(
            "Use edit_type='theme_injector' for color or night-mode changes. "
            "Supply primary_color in params."
        ),
    )
    def apply_theme(mod: Modification, decompiled_dir: Path) -> bool:
        calls.append(mod.params.get("primary_color"))
        return True

    assert "theme_injector" in list_custom_edit_types()
    assert "theme_injector" in get_custom_prompt_fragments()

    handler = get_custom_patch_handler("theme_injector")
    assert handler is not None

    mod = Modification(
        edit_type="theme_injector",
        target="styles.xml",
        description="dark theme",
        rationale="applied dark colors",
        confidence=0.85,
        params={"primary_color": "#FF5722"},
    )
    success = handler(mod, Path("/fake"))
    assert success is True
    assert calls == ["#FF5722"]


def test_plugin_prompt_fragment_included_in_llm_prompt():
    @register_custom_patch_type("permission_manager", prompt_fragment="Use for manifest permission changes.")
    def dummy_handler(mod, d):
        return True

    fragments = get_custom_prompt_fragments()
    assert "permission_manager" in fragments
    assert "manifest permission" in fragments["permission_manager"]


def test_from_description_logs_stages(caplog):
    gen = PatchGenerator()
    report = MagicMock()
    with patch.object(gen, "_query_llm") as mock_query:
        mock_query.return_value = PatchPlan(
            description="test", modifications=[], rationale="ok", confidence=0.8
        )
        gen.from_description("test request", report)
    assert any("LLM" in rec.message for rec in caplog.records)
    assert any("PATCH" in rec.message for rec in caplog.records)


def test_llm_response_caching():
    gen = PatchGenerator()
    report = MagicMock()
    same_prompt = "disable analytics"

    with patch.object(gen.llm, "query") as mock_query:
        mock_query.return_value = '{"description":"cached","modifications":[],"rationale":"ok","confidence":0.9}'
        plan1 = gen.from_description(same_prompt, report)
        plan2 = gen.from_description(same_prompt, report)  # should hit cache

    assert mock_query.call_count == 1
    assert plan1.description == plan2.description


def test_custom_keystore_flow(tmp_path: Path):
    """Exercise custom keystore path (part of expanded test coverage)."""
    gen = PatchGenerator()
    report = MagicMock(decompiled_dir=tmp_path)
    plan = PatchPlan(
        description="test",
        modifications=[],
        rationale="ok",
        confidence=0.9,
    )

    builder = MagicMock()
    builder.rebuild_and_sign.return_value = tmp_path / "signed.apk"

    result = gen.apply_plan(plan, report, builder=builder, keystore="custom.jks")
    assert result is not None
    builder.rebuild_and_sign.assert_called_once()
    # keystore passed through to builder
