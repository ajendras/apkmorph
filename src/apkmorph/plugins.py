"""Plugin registry for custom patch types.

Provides a decorator @register_custom_patch_type(edit_type, prompt_fragment=...)
that registers a handler function together with an optional LLM prompt fragment.
The fragment is automatically injected into the system prompt by LLMClient so
the model knows when to emit the custom edit_type and what parameters to supply.

get_registered_patch_types() returns the mapping used by the LLM.
get_patch_handler() is used by SmaliEditor (or PatchGenerator) to dispatch
custom modifications at apply time.

The registry is global but can be cleared for test isolation. All operations
are pure-Python and have no side effects on the decompiled tree.
"""

from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from apkmorph.models import Modification

# Global registry: edit_type -> {"handler": func, "prompt_fragment": str}
_registry: Dict[str, Dict[str, Any]] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable[[Callable[[Modification, Path], bool]], Callable[[Modification, Path], bool]]:
    """Decorator to register a custom patch handler.

    Args:
        edit_type: Unique string identifier (e.g. "theme_injector")
        prompt_fragment: Optional text injected into the LLM system prompt
            describing when and how to use this edit_type. If omitted the
            type is still registered but will not appear in LLM guidance.

    The decorated function must have signature:
        (mod: Modification, decompiled_dir: Path) -> bool

    Example:
        @register_custom_patch_type(
            "theme_injector",
            prompt_fragment=(
                "Use edit_type='theme_injector' when the request involves colors, "
                "dark/light mode, or full theme overlays. Supply params such as "
                "primary_color, accent_color, night_mode_enabled."
            )
        )
        def inject_theme(mod: Modification, decompiled_dir: Path) -> bool:
            ...
    """
    if not isinstance(edit_type, str) or not edit_type.strip():
        raise ValueError("edit_type must be a non-empty string")

    def decorator(
        func: Callable[[Modification, Path], bool]
    ) -> Callable[[Modification, Path], bool]:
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

    Only entries that supplied a non-empty prompt_fragment are included.
    Used by LLMClient to enrich the system prompt with domain-specific
    guidance for custom patch types.
    """
    return {
        etype: info["prompt_fragment"]
        for etype, info in _registry.items()
        if info.get("prompt_fragment")
    }


def get_patch_handler(edit_type: str) -> Optional[Callable[[Modification, Path], bool]]:
    """Return the registered handler callable for the given edit_type, or None."""
    entry = _registry.get(edit_type)
    if entry and callable(entry.get("handler")):
        return entry["handler"]
    return None


def clear_registry() -> None:
    """Clear the internal registry.

    Intended for test isolation so that test registrations do not leak
    into subsequent tests.
    """
    _registry.clear()
