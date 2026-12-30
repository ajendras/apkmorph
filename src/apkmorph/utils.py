"""Utility functions for APK Morph.

Includes subprocess wrappers for apktool/adb with logging, report generation,
safe file operations and the rich logging setup.
"""

import logging
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, List

from rich.console import Console
from rich.logging import RichHandler

if TYPE_CHECKING:
    from apkmorph.models import AnalysisReport

console = Console()
logger = logging.getLogger(__name__)


def setup_logging(verbose: bool = False, debug: bool = False) -> None:
    """Configure rich-formatted logging for the entire application.

    - No flags: only WARNING+ (quiet)
    - --verbose: INFO level with a line for every major stage
      (decompile, cache check, LLM query, each modification, rebuild, install, rollback)
    - --debug: DEBUG level + file paths, full tracebacks, and source locations

    Uses RichHandler so output is color-coded, supports markup, and looks beautiful.
    """
    level = logging.DEBUG if debug else logging.INFO if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[
            RichHandler(
                console=console,
                show_time=True,
                show_path=debug,
                rich_tracebacks=True,
                tracebacks_show_locals=debug,
                markup=True,
            )
        ],
        force=True,
    )
    for pkg in ("apkmorph", "apkmorph.analyzer", "apkmorph.llm", "apkmorph.patch_generator", "apkmorph.builder"):
        logging.getLogger(pkg).setLevel(level)
    logger.debug("Rich logging initialized at level %s", logging.getLevelName(level))


def run_apktool(args: List[str]) -> None:
    """Run apktool with logging of the exact command."""
    cmd = ["apktool"] + args
    logger.debug("Running: %s", " ".join(cmd))
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        logger.debug("apktool succeeded")
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
        logger.error("apktool failed: %s", stderr)
        raise
    except FileNotFoundError:
        logger.error("apktool not found on PATH. Please install from https://ibotpeaches.github.io/Apktool/")
        raise


def run_adb(args: List[str]) -> str:
    """Run an adb command and return its stdout."""
    cmd = ["adb"] + args
    logger.debug("Running adb: %s", " ".join(cmd))
    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return result.stdout.strip()
    except subprocess.CalledProcessError as exc:
        logger.error("adb failed: %s", exc.stderr)
        raise
    except FileNotFoundError:
        logger.error("adb not found. Install Android SDK platform-tools.")
        raise


def generate_report_md(report: "AnalysisReport") -> str:
    """Generate a markdown summary of an AnalysisReport."""
    logger.debug("Generating markdown report for package %s", report.package_name)
    lines = [
        f"# Analysis Report — {report.apk_path.name}",
        "",
        f"**Package:** `{report.package_name}`",
        f"**Version:** {report.version_name} (code {report.version_code})",
        f"**SDK:** minSdk {report.min_sdk} / targetSdk {report.target_sdk}",
        f"**Main activity:** `{report.main_activity}`",
        f"**Components:** {len(report.components)}",
        f"**Strings extracted:** {len(report.strings)}",
        "",
        "## Permissions",
    ]
    lines.extend(f"- `{p}`" for p in report.permissions)
    lines.append("\n## Runtime Observations")
    observations = report.runtime_observations or ["(none — run with Frida support for live data)"]
    lines.extend(f"- {obs}" for obs in observations[:10])
    return "\n".join(lines)


def safe_copytree(src: Path, dst: Path) -> None:
    """Copy a directory tree, removing destination first if it exists."""
    logger.debug("Copying tree %s → %s", src, dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
