"""Custom patch type plugin registry.

Provides a decorator-based API for registering new edit_type handlers.
LLMClient automatically pulls registered types + their prompt_fragments
to enrich the system prompt. SmaliEditor dispatches unknown edit_types
to the registered handler. All operations are local and the registry
is cleared only in tests.

Consistent with the extensibility documented in README.md (theme_injector
example, manifest edits, plugin dispatch tests).
"""

from typing import Any, Callable, Dict, Optional
from functools import wraps
from pathlib import Path

from apkmorph.models import Modification


# Global registry: edit_type -> {"handler": func, "prompt_fragment": str}
_registry: Dict[str, Dict[str, Any]] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable:
    """Decorator to register a custom patch handler.

    The handler receives a Modification and the decompiled Path and must
    return True on success. The prompt_fragment (if supplied) is injected
    into the LLM system prompt so the model knows when to emit the custom
    edit_type and what parameters to provide.

    Args:
        edit_type: Identifier used in PatchPlan (e.g. "theme_injector").
        prompt_fragment: Domain-specific guidance for the LLM.

    Returns:
        The original function (decorated for registration).
    """
    if not edit_type or not isinstance(edit_type, str):
        raise ValueError("edit_type must be a non-empty string")

    def decorator(func: Callable[[Modification, Path], bool]) -> Callable:
        _registry[edit_type] = {
            "handler": func,
            "prompt_fragment": prompt_fragment.strip(),
        }

        @wraps(func)
        def wrapper(mod: Modification, decompiled_dir: Path) -> bool:
            return func(mod, decompiled_dir)

        return wrapper

    return decorator


def get_registered_patch_types() -> Dict[str, str]:
    """Return mapping of registered edit_type -> prompt_fragment.

    Only types that supply a non-empty fragment are returned. Called by
    LLMClient to build a richer system prompt that includes custom patch
    types. This is the missing symbol that caused the ImportError in
    test collection.
    """
    return {
        name: info["prompt_fragment"]
        for name, info in _registry.items()
        if info.get("prompt_fragment")
    }


def get_handler_for_type(edit_type: str) -> Optional[Callable[[Modification, Path], bool]]:
    """Return the registered handler for an edit_type or None.

    Used by SmaliEditor.apply_modification() to dispatch custom types
    (manifest edits, theme_injector, etc.).
    """
    entry = _registry.get(edit_type)
    if entry and callable(entry.get("handler")):
        return entry["handler"]
    return None


def list_registered_types() -> list[str]:
    """Return list of all registered custom edit_types (for tests)."""
    return list(_registry.keys())


def _reset_registry() -> None:
    """Clear the registry. For use in tests only."""
    _registry.clear()
