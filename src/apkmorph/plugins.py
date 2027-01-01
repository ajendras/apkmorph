"""Plugin registry for custom patch handlers.

This module implements a simple, decorator-based plugin system. Custom patch
types (edit_type values) can be registered with a handler function and an
(optional) prompt fragment. The LLM prompt builder automatically includes
all registered fragments so the model learns the correct edit_type and
parameter shape to emit. PatchGenerator and SmaliEditor use
get_custom_patch_handler() to dispatch at apply time.

Consistent with the rest of the codebase: pure functions, detailed docstrings,
Pydantic models for data, local-only, no side effects on registration.
"""

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from apkmorph.models import Modification


# Global registries (populated at import time by decorators)
_handlers: Dict[str, Callable[[Modification, Path], bool]] = {}
_prompt_fragments: Dict[str, str] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable[[Callable[[Modification, Path], bool]], Callable[[Modification, Path], bool]]:
    """Decorator that registers a handler for a custom edit_type.

    Args:
        edit_type: The string identifier used in PatchPlan.modifications
            (e.g. "theme_injector").
        prompt_fragment: Optional text that explains to the LLM when to
            select this edit_type and what params it should supply. This
            text is automatically merged into the system prompt.

    Returns:
        The original function (decorator is non-mutating at call time).

    Example:
        @register_custom_patch_type(
            "theme_injector",
            prompt_fragment=(
                "Use when the user asks for color or dark-mode changes. "
                "Provide params.primary_color, params.night_mode_enabled."
            ),
        )
        def apply_theme(mod: Modification, decompiled_dir: Path) -> bool:
            ...
    """
    key = edit_type.strip().lower()
    if not key:
        raise ValueError("edit_type cannot be empty")

    def decorator(
        func: Callable[[Modification, Path], bool]
    ) -> Callable[[Modification, Path], bool]:
        _handlers[key] = func
        if prompt_fragment and prompt_fragment.strip():
            _prompt_fragments[key] = prompt_fragment.strip()
        return func  # return original so it can be used directly

    return decorator


def get_custom_patch_handler(
    edit_type: str,
) -> Optional[Callable[[Modification, Path], bool]]:
    """Return the registered handler for edit_type or None.

    The caller (usually SmaliEditor.apply_modification or
    PatchGenerator.apply_plan) should fall back to generic handling
    when None is returned.
    """
    if not edit_type:
        return None
    return _handlers.get(edit_type.strip().lower())


def get_custom_prompt_fragments() -> str:
    """Return a single string containing guidance for all registered
    custom patch types. Intended for inclusion in the LLM system prompt
    inside PatchGenerator.
    """
    if not _prompt_fragments:
        return ""

    parts = ["\n\nRegistered custom patch types:"]
    for etype, fragment in sorted(_prompt_fragments.items()):
        parts.append(f"  * {etype}: {fragment}")
    return "\n".join(parts)


def list_custom_patch_types() -> List[str]:
    """Return sorted list of all registered custom edit_type names."""
    return sorted(_handlers.keys())


# Convenience for testing / introspection
def clear_custom_registry() -> None:
    """Clear all registrations. Used only by tests."""
    _handlers.clear()
    _prompt_fragments.clear()
