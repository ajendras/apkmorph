"""Plugin registry for custom patch handlers.

Provides a decorator-based extension system so that users (and gallery templates)
can introduce new edit_type values. The decorator optionally accepts a
prompt_fragment that is automatically injected into the LLM system prompt,
giving the model domain-specific guidance on when to emit the new type and
what parameters to supply.

get_custom_patch_handler() is used internally by PatchGenerator and SmaliEditor
to dispatch modifications. All operations are local and the registry lives for
the lifetime of the Python process.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, Optional

from apkmorph.models import Modification

# Global registries populated by the decorator. Using a leading underscore
# keeps the implementation detail out of the public namespace while still
# allowing test access via the getter functions.
_HANDLERS: Dict[str, Callable[[Modification, Path], bool]] = {}
_PROMPT_FRAGMENTS: Dict[str, str] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable:
    """Decorator to register a new custom patch type.

    The decorated callable must have the signature
    (mod: Modification, decompiled_dir: Path) -> bool and should return
    True on success. Side-effects are applied directly to the decompiled
    tree (Smali edits, XML changes, resource updates, etc.).

    If a prompt_fragment is supplied it is merged into the LLM system prompt
    so the model learns the semantics of the new edit_type.

    Registration is idempotent; calling the decorator again for the same
    edit_type will replace the previous handler and fragment.

    Example:
        @register_custom_patch_type(
            "theme_injector",
            prompt_fragment=(
                "Use edit_type='theme_injector' for color or night-mode "
                "requests. Supply params.primary_color, params.night_mode_enabled."
            )
        )
        def inject_theme(mod: Modification, decompiled_dir: Path) -> bool:
            ...
    """
    def decorator(func: Callable[[Modification, Path], bool]) -> Callable:
        _HANDLERS[edit_type] = func
        if prompt_fragment.strip():
            _PROMPT_FRAGMENTS[edit_type] = prompt_fragment.strip()
        return func

    return decorator


def get_custom_patch_handler(edit_type: str) -> Optional[Callable[[Modification, Path], bool]]:
    """Return the registered handler for the given edit_type or None.

    Called by PatchGenerator.apply_modification() (and by SmaliEditor) to
    dispatch custom patch logic. Returns None for built-in types (smali,
    xml, resource, manifest) so the caller falls back to the default path.
    """
    return _HANDLERS.get(edit_type)


def get_custom_prompt_fragments() -> Dict[str, str]:
    """Return a copy of all registered prompt fragments.

    Used by LLMClient and PatchGenerator when constructing the system prompt.
    This makes custom patch types fully discoverable by the model without
    any hard-coded strings.
    """
    return dict(_PROMPT_FRAGMENTS)


def list_registered_plugins() -> list[str]:
    """Return the list of all currently registered custom edit_type names.

    Useful for debugging, gallery metadata, or UI display of available
    extensions.
    """
    return list(_HANDLERS.keys())


def clear_registry() -> None:
    """Clear all registered handlers and fragments.

    Intended for test isolation only; never call from production code.
    """
    _HANDLERS.clear()
    _PROMPT_FRAGMENTS.clear()
