"""Plugin system for extensible patch types.

Provides ``@register_custom_patch_type`` decorator that registers a handler
for a given ``edit_type`` together with an optional LLM prompt fragment.
The fragment is automatically injected into the system prompt by LLMClient
so the model receives domain-specific guidance (e.g. when to emit a custom
``edit_type`` and what ``params`` it should supply).

``get_registered_patch_types()`` and ``get_patch_handler()`` are used by
``llm.py`` (prompt building) and ``patch_generator.py`` / ``smali.py``
(dispatch). ``clear_registry()`` is for test isolation only.

Consistent with the style of analyzer.py, builder.py and the extensibility
section of the README.
"""

from typing import Any, Callable, Dict

from pathlib import Path

from apkmorph.models import Modification


# edit_type -> {"handler": callable, "prompt_fragment": str}
_registry: Dict[str, Dict[str, Any]] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable:
    """Decorator to register a custom patch handler.

    The wrapped function must have signature
    ``(mod: Modification, decompiled_dir: Path) -> bool`` and return True on
    success. The ``prompt_fragment`` is merged into the LLM system prompt.
    """
    if not edit_type or not isinstance(edit_type, str):
        raise ValueError("edit_type must be a non-empty string")

    def decorator(func: Callable[[Modification, Path], bool]) -> Callable:
        _registry[edit_type] = {
            "handler": func,
            "prompt_fragment": prompt_fragment.strip(),
        }
        return func

    return decorator


def get_registered_patch_types() -> Dict[str, Dict[str, Any]]:
    """Return a copy of the registry.

    Called by LLMClient._build_system_prompt() to enrich the prompt with
    custom-type guidance and by PatchGenerator for handler lookup.
    """
    return dict(_registry)


def get_patch_handler(edit_type: str) -> Callable | None:
    """Return the registered handler callable for ``edit_type`` (or None)."""
    entry = _registry.get(edit_type)
    if entry and "handler" in entry:
        return entry["handler"]
    return None


def clear_registry() -> None:
    """Clear the registry (used by test fixtures only)."""
    _registry.clear()
