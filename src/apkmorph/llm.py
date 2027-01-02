"""LLM client module.

Handles querying Ollama with enriched prompts that include AnalysisReport
context, registered plugin fragments, and parses the JSON response into
a PatchPlan. Features in-memory caching for identical queries.
"""

import json
from typing import Any, Dict

from loguru import logger
import ollama
from pydantic import ValidationError

from apkmorph.models import AnalysisReport, PatchPlan
from apkmorph.plugins import get_registered_patch_types


# Module-level cache: (description, model, package_name) -> raw LLM text
_response_cache: Dict[Any, str] = {}


class LLMClient:
    """Client to translate natural language into PatchPlan using local LLM."""

    def __init__(self, model: str = "llama3.2", temperature: float = 0.15) -> None:
        self.model = model
        self.temperature = temperature
        self.cache_enabled = True

    def clear_cache(self) -> None:
        """Clear the shared response cache."""
        _response_cache.clear()
        logger.debug("LLM cache cleared")

    def query(self, description: str, report: AnalysisReport) -> PatchPlan:
        """Query the model and return parsed PatchPlan. Uses cache when possible."""
        if not description.strip():
            raise ValueError("Description must not be empty")

        cache_key = (description.strip(), self.model, report.package_name)
        if self.cache_enabled and cache_key in _response_cache:
            logger.info("[LLM] Cache hit")
            return self._parse_llm_response(_response_cache[cache_key])

        logger.info(f"[LLM] Querying model '{self.model}' for '{description[:60]}...'")
        system_prompt = self._build_system_prompt(report)
        try:
            resp = ollama.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": description},
                ],
                options={"temperature": self.temperature, "num_ctx": 8192},
            )
            content = resp["message"]["content"].strip()
            _response_cache[cache_key] = content
            return self._parse_llm_response(content)
        except Exception as e:  # pragma: no cover
            logger.error(f"[LLM] Ollama error: {e}")
            raise RuntimeError(f"LLM query failed: {e}") from e

    def _build_system_prompt(self, report: AnalysisReport) -> str:
        registered = get_registered_patch_types()
        plugin_guidance = ""
        if registered:
            plugin_guidance = "Registered custom edit_types and guidance:\n"
            for name, data in registered.items():
                frag = data.get("prompt_fragment", "Use when appropriate.")
                plugin_guidance += f"  - {name}: {frag}\n"

        prompt = f"""You are APK Morph's expert patch generator.

Given an APK analysis report, produce a JSON PatchPlan for the user's request.

APK Info:
- Package: {report.package_name}
- Components: {len(report.components)} total ({', '.join(report.components[:5]) if report.components else 'none'}...)
- Strings: {len(report.strings)} extracted
- Runtime observations: {len(report.runtime_observations or [])}

{plugin_guidance}
Respond with valid JSON only using this schema:
{{"rationale": "string explaining the changes and rationale",
"confidence": float between 0 and 1,
"modifications": array of objects with keys:
  "edit_type": "smali" | "resource" | "xml" | "manifest" | "<custom>",
  "description": "what this does",
  "confidence": float,
  "class_name", "method_name", "before", "after" for smali edits,
  "params": dict for other types e.g. {{"permission": "android.permission.CAMERA", "action": "remove"}}
}}

Be conservative, prefer targeted edits, explain why the change achieves the goal.
Only return the JSON object. No extra text.
"""
        return prompt

    def _parse_llm_response(self, text: str) -> PatchPlan:
        """Clean and parse JSON into PatchPlan, with fallback."""
        cleaned = text.strip()
        if "```json" in cleaned:
            cleaned = cleaned.split("```json")[1].split("```")[0].strip()
        elif cleaned.startswith("```"):
            cleaned = cleaned.split("```", 2)[1].strip()
        try:
            data = json.loads(cleaned)
            if isinstance(data, dict) and "modifications" in data:
                for m in data["modifications"]:
                    if "confidence" not in m:
                        m["confidence"] = 0.75
            plan = PatchPlan.model_validate(data)
            logger.info(f"[LLM] Parsed plan with confidence {plan.confidence}")
            return plan
        except (json.JSONDecodeError, ValidationError, TypeError) as exc:
            logger.warning(f"[LLM] Parse error: {exc}. Using fallback plan.")
            return PatchPlan(
                rationale="Could not parse LLM output into valid plan.",
                confidence=0.3,
                modifications=[],
            )


def get_llm_client(model: str | None = None) -> LLMClient:
    if model is None:
        return LLMClient()
    return LLMClient(model=model)
