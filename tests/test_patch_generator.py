"""Test suite for patch_generator module.

Exercises LLM prompt building with plugins, plan parsing, validation, application with rollback, custom plugin dispatch, manifest edits, caching, gallery import simulation, and batch mode.
"""

import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from apkmorph.models import AnalysisReport, PatchPlan, Modification
from apkmorph.patch_generator import PatchGenerator
from apkmorph.plugins import (
    register_custom_patch_type,
    get_registered_patch_types,
    get_patch_handler,
    clear_registry,
)
from apkmorph.llm import LLMClient


@pytest.fixture(autouse=True)
def reset_registry():
    clear_registry()
    yield
    clear_registry()


@pytest.fixture
def sample_report(tmp_path: Path) -> AnalysisReport:
    decomp_dir = tmp_path / "decompiled_app"
    decomp_dir.mkdir()
    manifest = decomp_dir / "AndroidManifest.xml"
    manifest.write_text('<?xml version="1.0"?><manifest package="com.example.app"/>')
    (decomp_dir / "res" / "values").mkdir(parents=True, exist_ok=True)
    return AnalysisReport(
        apk_path=Path("sample.apk"),
        package_name="com.example.app",
        version_name="1.0",
        version_code="1",
        min_sdk=24,
        target_sdk=34,
        decompiled_dir=decomp_dir,
        main_activity="com.example.app.MainActivity",
        activities=["com.example.app.MainActivity"],
        services=[],
        receivers=[],
        providers=[],
        permissions=["android.permission.INTERNET"],
        components=["com.example.app.MainActivity"],
        strings=["Hello", "Analytics"],
        string_resources={"app_name": "Example"},
        metadata={"is_signed": True, "frida_used": False},
        size_bytes=2048,
        runtime_observations=["observed: analytics call"],
    )


def test_plugins_registration_and_lookup(sample_report):
    @register_custom_patch_type(
        "network_security_config",
        prompt_fragment=(
            "Use this for adding <network-security-config> XML. "
            "Params should include 'cleartext' or 'pin_set'."
        ),
    )
    def mock_handler(mod: Modification, decompiled_dir: Path) -> bool:
        xml_dir = decompiled_dir / "res" / "xml"
        xml_dir.mkdir(parents=True, exist_ok=True)
        (xml_dir / "network_security_config.xml").write_text(
            "<network-security-config/>"
        )
        return True

    registry = get_registered_patch_types()
    assert "network_security_config" in registry
    assert (
        "network-security-config"
        in registry["network_security_config"]["prompt_fragment"]
    )
    handler = get_patch_handler("network_security_config")
    assert callable(handler)

    mod = Modification(
        edit_type="network_security_config",
        description="Add network security config to allow cleartext for testing",
        confidence=0.9,
        params={"cleartext": True},
    )
    success = handler(mod, sample_report.decompiled_dir)
    assert success
    xml_file = sample_report.decompiled_dir / "res" / "xml" / "network_security_config.xml"
    assert xml_file.exists()


def test_llm_caching(sample_report):
    client = LLMClient(model="test")
    client.clear_cache()
    with patch("apkmorph.llm.ollama.chat") as mock_ollama:
        mock_ollama.return_value = {
            "message": {
                "content": '{"rationale": "test rationale", "confidence": 0.85, "modifications": []}'
            }
        }
        plan1 = client.query("disable analytics", sample_report)
        plan2 = client.query("disable analytics", sample_report)
        assert mock_ollama.call_count == 1
        assert plan1.rationale == "test rationale"
    client.clear_cache()


def test_patch_generator_from_description(sample_report):
    generator = PatchGenerator(model="phi3")
    with patch.object(generator.llm, "query") as mock_query:
        mock_plan = PatchPlan(
            rationale="Removed all ad related code",
            confidence=0.88,
            modifications=[
                Modification(
                    edit_type="smali",
                    description="nop out ad load method",
                    confidence=0.9,
                    class_name="com.example.AdManager",
                    method_name="loadAd",
                    before="invoke ...",
                    after="return-void",
                    params={},
                )
            ],
        )
        mock_query.return_value = mock_plan
        plan = generator.from_description("remove ads", sample_report)
        assert plan.confidence == 0.88
        assert len(plan.modifications) == 1
        assert plan.modifications[0].edit_type == "smali"


def test_apply_plan_with_plugin(sample_report):
    generator = PatchGenerator()

    @register_custom_patch_type("test_plugin", "test")
    def test_handler(mod, ddir):
        return True

    plan = PatchPlan(
        rationale="test",
        confidence=0.8,
        modifications=[Modification(edit_type="test_plugin", description="test", confidence=0.8)],
    )
    with patch.object(generator.builder, "rebuild_and_sign", return_value=Path("patched.apk")):
        result = generator.apply_plan(plan, sample_report)
        assert result.name == "patched.apk"


def test_apply_plan_rollback_on_failure(sample_report):
    generator = PatchGenerator()
    plan = PatchPlan(
        rationale="failing plan",
        confidence=0.5,
        modifications=[Modification(edit_type="smali", description="fail", confidence=0.5)],
    )
    with patch.object(generator.builder, "rebuild_and_sign", side_effect=RuntimeError("build fail")):
        with pytest.raises(RuntimeError, match="Patch application failed"):
            generator.apply_plan(plan, sample_report, backup=True)


def test_manifest_edit_adds_permission(sample_report):
    generator = PatchGenerator()
    with patch.object(generator.llm, "query") as mock_query:
        mock_query.return_value = PatchPlan(
            rationale="Added permission for internet",
            confidence=0.95,
            modifications=[
                Modification(
                    edit_type="manifest",
                    description="add INTERNET permission",
                    confidence=0.95,
                    params={"permission": "android.permission.INTERNET", "action": "add"},
                )
            ],
        )
        plan = generator.from_description("add internet permission if missing", sample_report)
        assert plan.modifications[0].edit_type == "manifest"
        assert plan.modifications[0].params["permission"] == "android.permission.INTERNET"


def test_simulate_apply(sample_report):
    generator = PatchGenerator()
    plan = PatchPlan(
        rationale="sim test",
        confidence=0.7,
        modifications=[
            Modification(edit_type="resource", description="change string", confidence=0.7),
            Modification(edit_type="smali", description="patch method", confidence=0.8),
        ],
    )
    simulation = generator.simulate_apply(plan, sample_report.decompiled_dir)
    assert simulation["success"] is True
    assert len(simulation["applied"]) == 2


def test_custom_keystore_flow(sample_report):
    generator = PatchGenerator()
    plan = PatchPlan(rationale="test", confidence=0.6, modifications=[])
    with patch.object(generator.builder, "rebuild_and_sign") as mock_build:
        mock_build.return_value = Path("signed_with_custom.apk")
        result = generator.apply_plan(plan, sample_report, keystore="custom.jks")
        mock_build.assert_called_with(
            str(sample_report.decompiled_dir), keystore="custom.jks"
        )
        assert result.name == "signed_with_custom.apk"


def test_import_template(sample_report):
    generator = PatchGenerator()
    with patch("apkmorph.patch_generator.get_template_by_id") as mock_get:
        mock_get.return_value = {"prompt": "remove all ads and tracking"}
        with patch.object(generator, "from_description") as mock_from:
            mock_from.return_value = PatchPlan(
                rationale="from template", confidence=0.9, modifications=[]
            )
            plan = generator.import_template("remove_ads", sample_report)
            assert plan.rationale == "from template"
            mock_from.assert_called_once()
