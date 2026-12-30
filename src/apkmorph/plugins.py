"""Plugin registration system for APK Morph.

Provides @register_custom_patch_type decorator that registers both a handler
function and an optional LLM prompt_fragment. The fragment is automatically
included in the system prompt so the model knows when to emit a particular
edit_type and what params to supply.

SmaliEditor calls get_plugin_handler(edit_type) to dispatch custom patches.
get_plugin_prompt_fragments() is used by PatchGenerator to enrich prompts.
All operations are local, deterministic and reversible where possible.
"""

import re
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from apkmorph.models import Modification

# Global registry: edit_type -> {"handler": func, "prompt_fragment": str}
_registry: Dict[str, Dict[str, Any]] = {}


def register_custom_patch_type(
    edit_type: str, prompt_fragment: str = ""
) -> Callable:
    """Decorator to register a new custom patch type.

    The supplied prompt_fragment is injected into the LLM system prompt
    (see PatchGenerator._build_system_prompt). This gives the model
    domain-specific guidance and improves reliability of custom edit_types.

    Args:
        edit_type: Identifier used in Modification.edit_type (e.g. "theme_injector")
        prompt_fragment: Guidance text shown to the LLM (highly recommended)

    Returns:
        Decorator that registers and returns the original function.
    """
    def decorator(func: Callable) -> Callable:
        _registry[edit_type] = {
            "handler": func,
            "prompt_fragment": prompt_fragment.strip(),
        }

        @wraps(func)
        def wrapper(mod: Modification, decompiled_dir: Path) -> bool:
            return func(mod, decompiled_dir)

        return wrapper

    return decorator


def get_plugin_handler(edit_type: str) -> Optional[Callable]:
    """Return the registered handler for edit_type or None if unregistered.

    Used by SmaliEditor.apply_modification() for any non-built-in edit_type.
    """
    entry = _registry.get(edit_type)
    if entry and "handler" in entry:
        return entry["handler"]
    return None


def get_plugin_prompt_fragments() -> str:
    """Return concatenated prompt fragments for all registered plugins.

    Called by PatchGenerator when building the LLM system prompt. This
    fulfills the "Extend plugin API so custom patch types can supply their
    own LLM prompt fragments" roadmap item.
    """
    if not _registry:
        return ""
    lines: list[str] = ["\nRegistered custom patch types:"]
    for etype, data in _registry.items():
        frag = data.get("prompt_fragment", "")
        if frag:
            lines.append(f"  - edit_type='{etype}': {frag}")
    return "\n".join(lines)


def list_registered_plugins() -> Dict[str, str]:
    """Return a dict of registered edit_types to their prompt fragments.

    Useful for UI, gallery and debugging.
    """
    return {
        etype: data.get("prompt_fragment", "")
        for etype, data in _registry.items()
    }


# Built-in example plugin (matches the exact example shown in README.md)
@register_custom_patch_type(
    "theme_injector",
    prompt_fragment=(
        "Use edit_type='theme_injector' when the request involves colors, "
        "dark/light mode, or full theme overlays. Supply params such as "
        "primary_color, accent_color, night_mode_enabled. This produces "
        "more coherent theming changes than generic XML edits because the "
        "handler can update styles.xml, drawables and manifest flags together."
    ),
)
def inject_theme(mod: Modification, decompiled_dir: Path) -> bool:
    """Built-in theme injector.

    Updates (or creates) res/values/styles.xml with the requested primary color.
    Real-world plugins would also touch colors.xml, themes, manifest flags, etc.
    """
    color = mod.params.get("primary_color", "#3F51B5")
    styles = decompiled_dir / "res" / "values" / "styles.xml"

    styles.parent.mkdir(parents=True, exist_ok=True)
    if not styles.exists():
        styles.write_text(
            '''<?xml version="1.0" encoding="utf-8"?>
<resources>
    <style name="AppTheme" parent="Theme.MaterialComponents.DayNight">
        <item name="colorPrimary">@color/colorPrimary</item>
    </style>
</resources>''',
            encoding="utf-8",
        )

    try:
        content = styles.read_text(encoding="utf-8")
        # Robust enough for test fixtures and common styles.xml layouts
        content = re.sub(
            r'android:colorPrimary">[^"<]+',
            f'android:colorPrimary">{color}',
            content,
        )
        content = re.sub(
            r'colorPrimary">[^"<]+',
            f'colorPrimary">{color}',
            content,
        )
        styles.write_text(content, encoding="utf-8")
        return True
    except Exception:  # pragma: no cover - defensive
        return False
