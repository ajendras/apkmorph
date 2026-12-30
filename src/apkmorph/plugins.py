"""Custom patch type plugin system.

Provides a decorator-based registry for new edit_type values. Each registered
type can supply a domain-specific prompt_fragment that is automatically merged
into the LLM system prompt by LLMClient (see get_custom_prompt_fragments).
Handlers are dispatched from SmaliEditor when a Modification uses a custom
edit_type.

Registration should occur at import time (before PatchGenerator.from_description
is called). The API is intentionally minimal and requires no TOML configuration.
Consistent with the rest of the codebase: detailed docstrings, type hints,
Path/Modification usage, and broad-except safety for handler calls.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict

from apkmorph.models import Modification

# Global registries populated by the decorator at import time.
_custom_patch_registry: Dict[str, Callable[[Modification, Path], bool]] = {}
_custom_prompt_fragments: Dict[str, str] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable[[Callable[[Modification, Path], bool]], Callable[[Modification, Path], bool]]:
    """Decorator to register a custom patch handler and optional LLM prompt fragment.

    The prompt_fragment is injected into the LLM system prompt so the model
    knows when to emit the edit_type and what parameters it should supply.
    This is the "extended plugin API" described in the README and roadmap.

    Args:
        edit_type: Unique string used in Modification.edit_type (e.g. "theme_injector").
        prompt_fragment: Plain-English guidance for the LLM. Highly recommended
            for reliable model output on domain-specific changes.

    Returns:
        A decorator that registers the wrapped function and returns it unchanged.

    Example:
        @register_custom_patch_type(
            "theme_injector",
            prompt_fragment=(
                "Use edit_type='theme_injector' when the request involves colors, "
                "dark/light mode, or full theme overlays. Supply params such as "
                "primary_color, accent_color, night_mode_enabled."
            ),
        )
        def inject_theme(mod: Modification, decompiled_dir: Path) -> bool:
            ...
    """

    def decorator(
        func: Callable[[Modification, Path], bool],
    ) -> Callable[[Modification, Path], bool]:
        _custom_patch_registry[edit_type] = func
        if prompt_fragment and prompt_fragment.strip():
            _custom_prompt_fragments[edit_type] = prompt_fragment.strip()
        return func

    return decorator


def get_custom_prompt_fragments() -> Dict[str, str]:
    """Return a copy of all registered custom prompt fragments.

    Called by LLMClient when constructing the system prompt. This gives the
    model richer, domain-specific guidance for each custom edit_type so it
    chooses the correct type and supplies the expected params more reliably.

    Returns:
        Dictionary mapping edit_type -> prompt_fragment.
    """
    return dict(_custom_prompt_fragments)


def get_custom_handlers() -> Dict[str, Callable[[Modification, Path], bool]]:
    """Return a copy of the registered custom patch handlers.

    Used internally by SmaliEditor.apply_modification to dispatch custom
    edit_types without hard-coding them.
    """
    return dict(_custom_patch_registry)


def apply_custom_patch(
    modification: Modification, decompiled_dir: Path
) -> bool:
    """Look up and invoke the registered handler for a custom edit_type.

    Returns False if no handler exists or if the handler raises an exception.
    This keeps patch application robust (consistent with rollback logic
    elsewhere in the codebase).

    Args:
        modification: The Modification object (must have a registered edit_type).
        decompiled_dir: Root of the decompiled APK tree.

    Returns:
        True if the handler reported success.
    """
    handler = _custom_patch_registry.get(modification.edit_type)
    if handler is None:
        return False
    try:
        return bool(handler(modification, decompiled_dir))
    except Exception:  # broad-except matches safety style in analyzer.py
        return False
