"""LLM client module.

Provides LLMClient that queries local Ollama models with a carefully crafted
system prompt that includes context from the AnalysisReport (components,
strings, runtime observations, available edit_types from plugins). 

Implements response caching for identical natural-language + model
combinations (in-memory dict, enabled by default). This avoids repeated
Ollama calls during testing, gallery imports, or iterative refinement.
Cache key normalizes whitespace; clear_cache() is provided for explicit
control. All operations stay local and match the project's logging style.
"""

import json
import logging
from typing import Dict

import ollama
from pydantic import ValidationError

from apkmorph.models import AnalysisReport, PatchPlan
from apkmorph.plugins import get_registered_patch_types

logger = logging.getLogger(__name__)


class LLMClient:
    """Client for interacting with local Ollama models.

    Builds a rich system prompt describing available modification types
    (including plugin-registered types and their prompt_fragments), APK
    context, and the requested change. The response is parsed into a
    PatchPlan.

    Caches raw LLM responses for identical (model, normalized natural
    language) pairs when cache_enabled=True. This speeds up repeated
    queries without affecting correctness for the same request. Cache
    is in-memory only.
    """

    def __init__(
        self,
        model: str = "llama3.2",
        temperature: float = 0.15,
        cache_enabled: bool = True,
    ) -> None:
        """Initialize the LLM client.

        Args:
            model: Ollama model name (default matches config.toml.example).
            temperature: Sampling temperature passed to Ollama.
            cache_enabled: Whether to cache responses for identical
                natural-language + model combinations.
        """
        self.model = model
        self.temperature = temperature
        self.cache_enabled = cache_enabled
        self._cache: Dict[str, str] = {}

    def _get_cache_key(self, natural_language: str) -> str:
        """Return a cache key for the model + normalized query.

        Whitespace is normalized so minor formatting differences hit the
        same cache entry.
        """
        normalized = " ".join(natural_language.strip().split())
        return f"{self.model}:{normalized}"

    def clear_cache(self) -> None:
        """Clear the in-memory response cache.

        Useful for tests or after config/model changes.
        """
        self._cache.clear()
        logger.debug("LLM response cache cleared")

    def query(self, natural_language: str, report: AnalysisReport) -> str:
        """Query the LLM for a patch plan.

        Returns a cached response immediately for identical natural-language
        + model combinations when caching is enabled. Otherwise builds the
        prompt, calls Ollama, caches the result (if enabled), and returns it.

        Args:
            natural_language: Plain-English request (e.g. "disable all analytics")
            report: AnalysisReport supplying context for the prompt

        Returns:
            Raw model response text (expected to contain JSON)

        Raises:
            RuntimeError: On Ollama errors
        """
        cache_key = self._get_cache_key(natural_language)
        if self.cache_enabled and cache_key in self._cache:
            logger.info(
                "[LLM] Cache hit for model=%s query='%s'",
                self.model,
                natural_language[:50] + ("..." if len(natural_language) > 50 else ""),
            )
            return self._cache[cache_key]

        prompt = self._build_prompt(natural_language, report)

        logger.info(
            "[LLM] Querying Ollama model %s for patch plan (cache miss)",
            self.model,
        )

        try:
            response = ollama.chat(
                model=self.model,
                messages=[
                    {"role": "system", "content": self._system_prompt()},
                    {"role": "user", "content": prompt},
                ],
                options={"temperature": self.temperature},
            )
            content = response["message"]["content"]
            if self.cache_enabled:
                self._cache[cache_key] = content
            logger.debug(
                "[LLM] Received %d chars from model, cached under key %s",
                len(content),
                cache_key[:30],
            )
            return content
        except Exception as exc:
            logger.error("[LLM] Ollama query failed: %s", exc)
            raise RuntimeError(f"LLM query failed: {exc}") from exc

    def _system_prompt(self) -> str:
        """Return the system prompt that instructs the model to respond with
        valid PatchPlan JSON. Automatically includes registered custom patch
        types and their domain-specific prompt fragments.
        """
        registered = get_registered_patch_types()
        plugin_info = ""
        if registered:
            plugin_info = "\nRegistered custom patch types:\n"
            for name, info in registered.items():
                fragment = info.get("prompt_fragment", "No description provided.")
                plugin_info += f"- {name}: {fragment}\n"

        return f"""You are an expert Android reverse-engineer.
You will be given an APK analysis report and a natural language request.
Respond ONLY with a single valid JSON object matching the PatchPlan schema.
Do not include explanations outside the JSON.

Available edit_types: smali, resource, xml, manifest{',' + ','.join(registered.keys()) if registered else ''}

{plugin_info}

The JSON must contain:
- rationale (string)
- confidence (float 0.0-1.0)
- modifications: array of objects with edit_type, target, change, params (object)

Be precise, minimal, correct, and respect the observed runtime behavior.
"""

    def _build_prompt(self, description: str, report: AnalysisReport) -> str:
        """Construct a focused user prompt containing the APK context and request."""
        obs = report.runtime_observations[:8] if report.runtime_observations else ["none"]
        return f"""APK Analysis Report:
Package: {report.package_name}
Version: {report.version_name or 'unknown'} (code: {report.version_code or 'unknown'})
Components ({len(report.components)}): {', '.join(report.components[:8])}
Runtime observations: {obs}
Extracted strings (sample): {report.strings[:10]}
String resources: {list(report.string_resources.keys())[:15]}

User request: {description}

Produce a PatchPlan that implements the request using the smallest possible
set of modifications. Prefer registered custom edit_types when they match
the intent."""

    def generate_patch_plan(self, description: str, report: AnalysisReport) -> PatchPlan:
        """High-level entry point used by PatchGenerator: query the LLM and
        parse the response into a validated PatchPlan.
        """
        raw_response = self.query(description, report)
        try:
            # Extract JSON block in case the model emits extra markdown/text
            start = raw_response.find("{")
            end = raw_response.rfind("}") + 1
            if start != -1 and end > start:
                json_str = raw_response[start:end]
            else:
                json_str = raw_response

            data = json.loads(json_str)
            plan = PatchPlan.model_validate(data)
            logger.info(
                "[LLM] Successfully parsed PatchPlan with %d modifications (confidence: %.2f)",
                len(plan.modifications),
                plan.confidence,
            )
            return plan
        except (json.JSONDecodeError, ValidationError, KeyError, TypeError) as exc:
            logger.error("[LLM] Failed to parse model response: %s", exc)
            # Minimal fallback plan (never raises)
            return PatchPlan(
                rationale="Failed to parse LLM output. Please try rephrasing your request.",
                confidence=0.0,
                modifications=[],
            )
