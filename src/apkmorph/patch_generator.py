"""Patch plan generation and application.

PatchGenerator orchestrates LLM query, plan validation, modification application
(including plugin dispatch via get_patch_handler), backup/rollback, and
integration with APKBuilder. Supports gallery templates, batch processing,
export, simulation and the curated templates described in the README.
"""

import json
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from loguru import logger
from pydantic import ValidationError

from apkmorph.llm import get_llm_client
from apkmorph.models import AnalysisReport, PatchPlan, Modification
from apkmorph.builder import APKBuilder
from apkmorph.plugins import get_patch_handler
from apkmorph.utils import safe_copytree


class PatchGenerator:
    """Generates and applies intelligent patches from natural language using LLM."""

    def __init__(self, model: str = "llama3.2") -> None:
        self.model = model
        self.llm = get_llm_client(model)
        self.builder = APKBuilder()

    def from_description(
        self, description: str, report: AnalysisReport, observe: bool = True
    ) -> PatchPlan:
        """Generate a PatchPlan from natural language description.

        Optionally enriches the report with runtime observations (placeholder
        for full analyzer.observe_runtime integration).
        """
        logger.info(f"[LLM] Generating patch plan for: {description}")
        plan = self.llm.query(description, report)
        if not self.validate(plan):
            logger.warning("Plan validation failed, using fallback")
            plan = PatchPlan(
                rationale="Fallback plan due to validation failure",
                confidence=0.5,
                modifications=[],
            )
        logger.info(
            f"[PATCH] Successfully parsed PatchPlan with {len(plan.modifications)} "
            f"modifications (confidence: {plan.confidence:.2f})"
        )
        return plan

    def validate(self, plan: PatchPlan) -> bool:
        """Basic validation of the PatchPlan."""
        if not isinstance(plan, PatchPlan):
            return False
        if not plan.modifications:
            logger.warning("Plan has no modifications")
            return False
        for mod in plan.modifications:
            if not mod.edit_type or not mod.description:
                return False
            if mod.confidence < 0.0 or mod.confidence > 1.0:
                return False
        return True

    def apply_plan(
        self,
        plan: PatchPlan,
        report: AnalysisReport,
        keystore: str | None = None,
        backup: bool = True,
    ) -> Path:
        """Apply the plan, with backup and rollback on failure."""
        decompiled = Path(report.decompiled_dir)
        if not decompiled.exists():
            raise FileNotFoundError(f"Decompiled dir not found: {decompiled}")

        backup_dir: Path | None = None
        if backup:
            backup_dir = decompiled.parent / f"{decompiled.name}_backup_{datetime.now():%H%M%S}"
            safe_copytree(decompiled, backup_dir)
            logger.info(f"[PATCH] Backed up decompiled tree to {backup_dir}")

        try:
            for mod in plan.modifications:
                logger.info(f"[PATCH] Applying modification type={mod.edit_type} ...")
                success = self._apply_modification(mod, decompiled)
                if not success:
                    logger.warning(f"Modification {mod.edit_type} failed, continuing")

            final_apk = self.builder.rebuild_and_sign(
                str(decompiled), keystore=keystore
            )
            logger.info(f"[BUILDER] Success! Signed APK: {final_apk}")
            return final_apk
        except Exception as exc:
            logger.error(f"[PATCH] Apply failed: {exc}. Rolling back...")
            if backup_dir and backup_dir.exists():
                if decompiled.exists():
                    shutil.rmtree(decompiled)
                safe_copytree(backup_dir, decompiled)
                logger.info("[PATCH] Rollback completed")
            raise RuntimeError(f"Patch application failed: {exc}") from exc

    def _apply_modification(self, mod: Modification, decompiled_dir: Path) -> bool:
        """Dispatch to plugin handler if registered, otherwise fall back to SmaliEditor."""
        handler = get_patch_handler(mod.edit_type)
        if handler:
            logger.info(f"Using custom plugin handler for {mod.edit_type}")
            try:
                return handler(mod, decompiled_dir)
            except Exception as e:  # pragma: no cover
                logger.error(f"Plugin handler failed: {e}")
                return False

        # Lazy import to avoid circular/import-order issues with smali.py
        from apkmorph.smali import SmaliEditor
        editor = SmaliEditor()
        try:
            return editor.apply_modification(mod, decompiled_dir)
        except Exception as e:  # pragma: no cover
            logger.error(f"Editor failed for {mod.edit_type}: {e}")
            return False

    def simulate_apply(self, plan: PatchPlan, decompiled_dir: Path) -> Dict[str, Any]:
        """Dry-run the plan without modifying files."""
        applied: List[str] = []
        for mod in plan.modifications:
            applied.append(mod.edit_type)
            logger.info(f"[SIMULATE] Would apply {mod.edit_type}: {mod.description}")
        return {
            "applied": applied,
            "success": True,
            "would_modify": len(applied),
        }

    def import_template(self, template_id: str, report: AnalysisReport) -> PatchPlan:
        """Import a curated gallery template and tailor it to the report."""
        from apkmorph.gallery import get_template_by_id
        template = get_template_by_id(template_id)
        if not template:
            raise ValueError(f"Template {template_id} not found")
        description = template.get("prompt", f"apply {template_id} template")
        logger.info(f"[GALLERY] Imported template '{template_id}'")
        return self.from_description(description, report, observe=False)

    def export(
        self, plan: PatchPlan, output_path: str | Path, fmt: str = "python"
    ) -> Path:
        """Export the plan as a standalone Python script or JSON."""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            data = plan.model_dump(mode="json")
            out.write_text(json.dumps(data, indent=2))
        else:  # python
            code = f'''"""
Generated patch for APK Morph.
Run with: python {out.name} <apk_path>
"""
from apkmorph.patch_generator import PatchGenerator
from apkmorph.analyzer import APKAnalyzer
from apkmorph.builder import APKBuilder
from apkmorph.models import PatchPlan, Modification
import sys
from pathlib import Path

if len(sys.argv) > 1:
    apk = sys.argv[1]
else:
    apk = "sample.apk"

analyzer = APKAnalyzer()
report = analyzer.decompile(apk)
generator = PatchGenerator()
plan = PatchPlan(
    rationale="{plan.rationale}",
    confidence={plan.confidence},
    modifications=[
'''
            for m in plan.modifications:
                code += (
                    f"        Modification(edit_type='{m.edit_type}', "
                    f"description='{m.description}', confidence={m.confidence}, "
                    f"params={m.params or {}}),\n"
                )
            code += """    ],
)
output = generator.apply_plan(plan, report)
print("Patched APK:", output)
"""
            out.write_text(code)
        logger.info(f"Exported plan as {fmt} to {out}")
        return out

    def batch(
        self, description: str, apk_paths: List[str], output_dir: Path | str = "patched"
    ) -> List[Path]:
        """Apply the same description to multiple APKs."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        results: List[Path] = []
        for apk in apk_paths:
            analyzer = APKAnalyzer()
            report = analyzer.decompile(apk)
            plan = self.from_description(description, report)
            final = self.apply_plan(plan, report)
            dest = output_dir / final.name
            shutil.copy(final, dest)
            results.append(dest)
            logger.info(f"Batch patched {apk} -> {dest}")
        return results
