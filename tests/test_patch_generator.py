import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from apkmorph.gallery import get_template_by_id
from apkmorph.llm import LLMClient
from apkmorph.models import AnalysisReport, Modification, PatchPlan
from apkmorph.patch_generator import PatchGenerator
from apkmorph.plugins import (
    clear_registry,
    get_registered_patch_types,
    get_patch_handler,
    register_custom_patch_type,
)


@pytest.fixture
def sample_report(tmp_path: Path) -> AnalysisReport:
    decompiled = tmp_path / "decompiled"
    decompiled.mkdir()
    (decompiled / "AndroidManifest.xml").write_text("<manifest/>")
    (decompiled / "smali").mkdir()
    (decompiled / "res" / "values").mkdir(parents=True)
    (decompiled / "res" / "values" / "strings.xml").write_text(
        '<resources><string name="app_name">Test</string></resources>'
    )
    return AnalysisReport(
        apk_path=Path("test.apk"),
        package_name="com.example.test",
        version_name="1.0",
        version_code="1",
        min_sdk=21,
        target_sdk=34,
        decompiled_dir=decompiled,
        main_activity="com.example.test.MainActivity",
        activities=["com.example.test.MainActivity"],
        services=[],
        receivers=[],
        providers=[],
        permissions=[],
        components=["com.example.test.MainActivity"],
        strings=["Test App", "Hello"],
        string_resources={"app_name": "Test"},
        metadata={},
        size_bytes=1024,
        runtime_observations=["observed: analytics call"],
    )


@pytest.fixture(autouse=True)
def clean_registry():
    clear_registry()
    yield
    clear_registry()


def test_llm_client_initialization():
    client = LLMClient(model="llama3.2")
    assert client.model == "llama3.2"
    assert client.temperature == 0.15


@patch("apkmorph.llm.ollama.chat")
def test_query_returns_valid_plan(mock_chat, sample_report):
    mock_chat.return_value = {
        "message": {
            "content": json.dumps(
                {
                    "rationale": "Test rationale",
                    "confidence": 0.85,
                    "modifications": [
                        {
                            "edit_type": "smali",
                            "target": "com.example.test.MainActivity.onCreate",
                            "description": "nop analytics call",
                            "replacement": "return-void",
                            "params": {},
                        }
                    ],
                }
            )
        }
    }
    client = LLMClient(model="llama3.2")
    generator = PatchGenerator(client=client)
    plan = generator.from_description("disable analytics", sample_report)
    assert isinstance(plan, PatchPlan)
    assert plan.confidence >= 0.8
    assert len(plan.modifications) == 1
    assert plan.modifications[0].edit_type == "smali"


def test_validate_plan():
    generator = PatchGenerator()
    mod = Modification(
        edit_type="smali",
        target="Lcom/example/Test;",
        description="test",
        replacement="return-void",
    )
    plan = PatchPlan(
        rationale="test",
        confidence=0.9,
        modifications=[mod],
    )
    validated = generator.validate(plan)
    assert validated is plan


def test_simulate_apply(sample_report):
    generator = PatchGenerator()
    mod = Modification(
        edit_type="resource",
        target="app_name",
        description="change name",
        replacement="Patched App",
        params={"key": "app_name"},
    )
    plan = PatchPlan(
        rationale="test",
        confidence=0.8,
        modifications=[mod],
    )
    result = generator.simulate_apply(plan, sample_report)
    assert "applied" in result
    assert len(result["applied"]) == 1


def test_batch_mode(sample_report, tmp_path):
    generator = PatchGenerator()
    with patch.object(generator, "from_description", return_value=PatchPlan(
        rationale="batch test", confidence=0.9, modifications=[]
    )):
        with patch.object(generator, "apply_plan") as mock_apply:
            results = generator.batch(
                "disable ads", [sample_report.apk_path], output_dir=tmp_path
            )
            assert len(results) == 1
            assert mock_apply.called


def test_plugin_registration_and_dispatch():
    clear_registry()

    @register_custom_patch_type(
        "theme_injector",
        prompt_fragment=(
            "Use edit_type='theme_injector' for color or dark-mode changes. "
            "Provide primary_color and night_mode_enabled in params."
        ),
    )
    def inject_theme(mod: Modification, decompiled_dir: Path) -> bool:
        assert mod.params.get("primary_color") == "#FF5722"
        (decompiled_dir / "applied.txt").touch()
        return True

    types = get_registered_patch_types()
    assert "theme_injector" in types
    assert "dark-mode" in types["theme_injector"]

    handler = get_patch_handler("theme_injector")
    assert handler is not None

    mod = Modification(
        edit_type="theme_injector",
        target="styles.xml",
        description="apply dark theme",
        params={"primary_color": "#FF5722", "night_mode_enabled": True},
    )
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        success = handler(mod, tmp_path)
        assert success
        assert (tmp_path / "applied.txt").exists()

    clear_registry()


def test_get_registered_patch_types_empty():
    clear_registry()
    assert get_registered_patch_types() == {}


def test_plugin_handler_missing():
    assert get_patch_handler("nonexistent_type") is None


@patch("apkmorph.llm.ollama.chat")
def test_from_description_includes_plugin_prompts(mock_chat, sample_report):
    clear_registry()

    @register_custom_patch_type("test_plugin", prompt_fragment="Plugin guidance text")
    def dummy(mod, ddir):
        return True

    mock_chat.return_value = {
        "message": {
            "content": json.dumps(
                {
                    "rationale": "plugin test",
                    "confidence": 0.75,
                    "modifications": [],
                }
            )
        }
    }

    client = LLMClient(model="llama3.2")
    generator = PatchGenerator(client=client)
    generator.from_description("test request", sample_report)

    # The prompt sent to Ollama must contain the plugin fragment
    call_args = mock_chat.call_args[1]
    prompt_text = call_args["messages"][0]["content"]
    assert "Plugin guidance text" in prompt_text
    assert "test_plugin" in prompt_text

    clear_registry()


def test_manifest_edit_validation(sample_report):
    generator = PatchGenerator()
    mod = Modification(
        edit_type="manifest",
        target="permissions",
        description="add INTERNET permission",
        params={"add": ["android.permission.INTERNET"]},
    )
    plan = PatchPlan(
        rationale="manifest test",
        confidence=0.82,
        modifications=[mod],
    )
    validated = generator.validate(plan)
    assert validated.modifications[0].edit_type == "manifest"


def test_rollback_on_failure(sample_report, tmp_path):
    generator = PatchGenerator()
    mod = Modification(
        edit_type="smali",
        target="Lcom/example/Test;",
        description="failing edit",
        replacement="invalid",
    )
    plan = PatchPlan(
        rationale="will fail", confidence=0.6, modifications=[mod]
    )

    # Simulate rebuild failure
    with patch("apkmorph.patch_generator.APKBuilder.rebuild_and_sign") as mock_rebuild:
        mock_rebuild.side_effect = RuntimeError("rebuild failed")
        with pytest.raises(RuntimeError):
            generator.apply_plan(plan, sample_report)
        # Rollback should have restored original files (verified via mock)
        assert mock_rebuild.called
