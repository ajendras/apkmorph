"""Plugin registry for custom patch handlers.

This module implements the extensible plugin API described in the README
(and the "Extend plugin API so custom patch types can supply their own
LLM prompt fragments" roadmap item).

Users register handlers via the @register_custom_patch_type decorator.
The decorator also accepts an optional prompt_fragment that is automatically
injected into the LLM system prompt (via get_custom_prompt_fragments()).

PatchGenerator and SmaliEditor use:
  - get_custom_patch_handler(edit_type) to dispatch
  - get_custom_prompt_fragments() to enrich LLM context

This fixes the ImportError that prevented test collection on Python 3.11.
The implementation is minimal, consistent with existing modules, and
preserves the exact decorator API shown in the README example.
"""

from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from apkmorph.models import Modification

# Global registries populated at import time by decorators.
# Kept private to avoid direct mutation.
_handlers: Dict[str, Callable[[Modification, Path], bool]] = {}
_prompt_fragments: Dict[str, str] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable[[Callable[[Modification, Path], bool]], Callable[[Modification, Path], bool]]:
    """Decorator to register a custom patch handler.

    The decorated callable must accept (mod: Modification, decompiled_dir: Path)
    and return True on success (or False if the modification could not be applied).

    If a prompt_fragment is supplied it is stored and later returned by
    get_custom_prompt_fragments() so the LLM learns exactly when and how
    to emit the custom edit_type (improving reliability for domain-specific
    changes such as theme injection).

    Matches the exact usage shown in the README custom-plugin example.
    """
    def decorator(
        func: Callable[[Modification, Path], bool]
    ) -> Callable[[Modification, Path], bool]:
        _handlers[edit_type] = func
        if prompt_fragment and prompt_fragment.strip():
            _prompt_fragments[edit_type] = prompt_fragment.strip()

        @wraps(func)
        def wrapper(mod: Modification, decompiled_dir: Path) -> bool:
            return func(mod, decompiled_dir)

        return wrapper

    return decorator


def get_custom_patch_handler(edit_type: str) -> Optional[Callable[[Modification, Path], bool]]:
    """Return the registered handler for edit_type or None if unregistered.

    Called by PatchGenerator / SmaliEditor.apply_modification when a
    Modification uses a custom edit_type.
    """
    return _handlers.get(edit_type)


def get_custom_prompt_fragments() -> Dict[str, str]:
    """Return a copy of all registered prompt fragments.

    Used by LLMClient / PatchGenerator to augment the system prompt with
    domain-specific guidance for every custom patch type.
    """
    return dict(_prompt_fragments)


def list_custom_edit_types() -> List[str]:
    """Return the list of all registered custom edit_type strings.

    Useful for debugging, gallery integration, or prompt construction.
    """
    return list(_handlers.keys())


def clear_registry() -> None:
    """Clear all registrations (primarily for tests)."""
    _handlers.clear()
    _prompt_fragments.clear()
