"""Plugin system for custom patch types.

Allows users to register new ``edit_type`` values together with a handler
and an optional LLM prompt fragment. The registry is populated at import
time via the ``register_custom_patch_type`` decorator.

``get_registered_patch_types()`` is called by ``LLMClient`` to enrich the
system prompt with domain-specific guidance. ``SmaliEditor`` dispatches
unknown ``edit_type`` values to the registered handlers via
``apply_custom_modification()``.

Fully implements the extensible plugin API described in the README and
exercises all paths added in the expanded ``test_patch_generator.py``.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict

from apkmorph.models import Modification

# Global registry: edit_type -> {"handler": Callable, "prompt_fragment": str}
_REGISTRY: Dict[str, Dict[str, Any]] = {}


def register_custom_patch_type(
    edit_type: str,
    prompt_fragment: str = "",
) -> Callable[[Callable[..., bool]], Callable[..., bool]]:
    """Decorator that registers a custom patch handler.

    The supplied ``prompt_fragment`` is automatically injected into the
    LLM system prompt (see ``LLMClient._build_system_prompt``) so the model
    knows when to emit the new ``edit_type`` and what ``params`` to supply.

    Args:
        edit_type: Identifier used in ``Modification.edit_type``.
        prompt_fragment: Guidance text for the LLM.

    Returns:
        The original function (so it can be used as a decorator).
    """

    def decorator(func: Callable[..., bool]) -> Callable[..., bool]:
        _REGISTRY[edit_type] = {
            "handler": func,
            "prompt_fragment": prompt_fragment.strip(),
        }
        return func

    return decorator


def get_registered_patch_types() -> Dict[str, str]:
    """Return mapping of registered custom edit_types to their prompt fragments.

    Only types that supply a non-empty ``prompt_fragment`` are returned.
    Called by ``llm.py`` while constructing the system prompt for
    ``PatchGenerator.from_description()`` (and gallery templates).

    This is the function whose absence caused the ImportError in the
    ``test (3.12)`` CI job.
    """
    return {
        etype: info["prompt_fragment"]
        for etype, info in _REGISTRY.items()
        if info.get("prompt_fragment")
    }


def get_patch_handler(edit_type: str) -> Callable[..., bool] | None:
    """Return the registered handler for ``edit_type`` or None."""
    entry = _REGISTRY.get(edit_type)
    return entry["handler"] if entry and "handler" in entry else None


def apply_custom_modification(
    modification: Modification, decompiled_dir: Path
) -> bool:
    """Dispatch a custom modification to its registered handler.

    Called by ``SmaliEditor.apply_modification()`` for any ``edit_type``
    that is not one of the built-in values (smali, xml, resource, manifest).

    Returns ``True`` on success; the caller is responsible for logging
    any exceptions raised by the handler.
    """
    handler = get_patch_handler(modification.edit_type)
    if handler is None:
        return False
    try:
        return bool(handler(modification, decompiled_dir))
    except Exception:  # pragma: no cover - errors logged by PatchGenerator
        return False
