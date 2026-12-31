"""Custom patch plugin registry.

This module implements a simple, decorator-based plugin system for extending
the set of supported Modification.edit_type values. Registered handlers are
dispatched by SmaliEditor when applying a plan. Each registration can supply
a prompt_fragment that is automatically included in the LLM system prompt
by PatchGenerator, improving the model's ability to select the correct
edit_type and params.

Registration is done at import time by calling the decorator on handler
functions. The registry is module-global.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Dict, Optional

from apkmorph.models import Modification


# Global registries (populated by decorator at import time)
_handlers: Dict[str, Callable[[Modification, Path], bool]] = {}
_prompt_fragments: Dict[str, str] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable:
    """Decorator that registers a handler for a custom edit_type.

    The handler receives a Modification and the decompiled_dir Path.
    It should perform the edit(s) and return True on success (False on failure).

    If prompt_fragment is supplied it is added to the LLM prompt so the
    model knows when and how to emit this edit_type (see README custom
    plugins section for a full example).

    Args:
        edit_type: Unique identifier string (e.g. "theme_injector")
        prompt_fragment: Guidance text for the LLM (highly recommended)

    Returns:
        The original function (standard decorator pattern).
    """
    def decorator(func: Callable[[Modification, Path], bool]) -> Callable[[Modification, Path], bool]:
        _handlers[edit_type] = func
        if prompt_fragment.strip():
            _prompt_fragments[edit_type] = prompt_fragment.strip()
        return func

    return decorator


def get_custom_patch_handler(
    edit_type: str,
) -> Optional[Callable[[Modification, Path], bool]]:
    """Retrieve the handler registered for the given edit_type.

    Used internally by PatchGenerator.validate() / apply_plan() and by
    SmaliEditor.apply_modification(). Returns None if no handler is
    registered (falling back to generic edit handling).
    """
    return _handlers.get(edit_type)


def get_custom_prompt_fragments() -> Dict[str, str]:
    """Return a copy of all registered prompt fragments.

    Called by PatchGenerator when constructing the system prompt for the LLM.
    This fulfills the "LLM prompt auto-detects them" contract.
    """
    return dict(_prompt_fragments)


def get_registered_types() -> list[str]:
    """Return list of all registered custom edit_type names (for introspection
    or testing).
    """
    return list(_handlers.keys())
