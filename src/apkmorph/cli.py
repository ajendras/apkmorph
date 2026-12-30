"""Command line interface for APK Morph.

Provides CLI commands for APK analysis, natural-language patch generation,
application of patches, explanation, and launching the Streamlit UI.
All commands support --verbose / --debug for rich-formatted logging of
each analysis and patching stage (decompilation, LLM query, modification
application, rebuild, device install, rollback, etc.).
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from apkmorph.models import AnalysisReport, PatchPlan
from apkmorph.analyzer import APKAnalyzer
from apkmorph.builder import APKBuilder
from apkmorph.patch_generator import PatchGenerator
from apkmorph.utils import generate_report_md, setup_logging
from apkmorph.gallery import list_gallery  # assumed available in gallery.py

app = typer.Typer(
    name="apkmorph",
    help="APK Morph — Natural-language AI tool for intelligent APK patching",
    add_completion=True,
    pretty_exceptions_show_locals=False,
    rich_markup_mode="rich",
)

console = Console()

# Simple persistent state for the current patch plan (used by apply/explain)
STATE_DIR = Path(".apkmorph")
STATE_DIR.mkdir(exist_ok=True)
PLANS_DIR = STATE_DIR / "plans"
PLANS_DIR.mkdir(exist_ok=True)


@app.callback()
def main(
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Enable rich INFO-level logging of every analysis and patching stage",
    ),
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Enable DEBUG-level logging with file paths and full tracebacks",
    ),
) -> None:
    """Shared options that configure rich logging for all subcommands."""
    setup_logging(verbose=verbose, debug=debug)


def _save_plan(plan: PatchPlan, plan_id: Optional[str] = None) -> str:
    if plan_id is None:
        plan_id = f"plan_{datetime.now():%Y%m%d_%H%M%S}"
    path = PLANS_DIR / f"{plan_id}.json"
    path.write_text(plan.model_dump_json(indent=2), encoding="utf-8")
    return plan_id


def _load_plan(plan_id: str) -> PatchPlan:
    path = PLANS_DIR / f"{plan_id}.json"
    if not path.exists():
        raise typer.BadParameter(f"Plan {plan_id} not found")
    data = json.loads(path.read_text(encoding="utf-8"))
    return PatchPlan.model_validate(data)


@app.command()
def analyze(
    apk: str = typer.Argument(..., help="Path to APK file"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output markdown report file"),
    force: bool = typer.Option(False, "--force", help="Force fresh decompilation (ignore cache)"),
) -> None:
    """Analyze an APK (decompilation, metadata, strings, optional runtime observation)."""
    analyzer = APKAnalyzer()
    console.print(f"[bold cyan]Analyzing[/bold cyan] {apk} ...")
    report: AnalysisReport = analyzer.decompile(apk, force=force)
    console.print(f"[green]✓ Analysis complete[/green] — {len(report.components)} components")
    if output:
        md_content = generate_report_md(report)
        Path(output).write_text(md_content, encoding="utf-8")
        console.print(f"[green]Report saved to[/green] {output}")
    else:
        console.print(Panel(generate_report_md(report), title="Analysis Report"))


@app.command()
def patch(
    description: str = typer.Argument(..., help="Natural-language description of desired changes"),
    apk: str = typer.Argument(..., help="Path to the APK"),
    model: str = typer.Option("llama3.2", "--model", "-m", help="Ollama model to use"),
    apply: bool = typer.Option(False, "--apply", help="Apply generated plan and rebuild"),
    install: bool = typer.Option(False, "--install", help="Install on connected device after build"),
    launch: bool = typer.Option(False, "--launch", help="Launch app after install"),
    plan_id: Optional[str] = typer.Option(None, "--plan-id", help="Custom ID for saved plan"),
) -> None:
    """Generate a PatchPlan from a natural-language request and optionally apply it."""
    analyzer = APKAnalyzer()
    report = analyzer.decompile(apk)
    report = analyzer.observe_runtime(report)
    generator = PatchGenerator(model=model)
    console.print(Panel(f"[bold]{description}[/bold]", title="Patch Request"))
    plan = generator.from_description(description, report)
    saved_id = _save_plan(plan, plan_id)
    console.print(f"[green]Plan saved as[/green] [bold]{saved_id}[/bold] (confidence {plan.confidence:.2f})")
    console.print(Panel(plan.rationale, title="LLM Rationale"))
    if apply:
        final_apk = generator.apply_plan(plan, report)
        console.print(f"[green]✓ Built[/green] {final_apk}")
        if install:
            builder = APKBuilder()
            builder.install_on_device(
                str(final_apk), report.package_name, report.main_activity, launch=launch
            )
            console.print("[green]✓ Installed and launched on device[/green]")


@app.command()
def batch(
    description: str = typer.Argument(..., help="Natural language description"),
    apks: List[str] = typer.Argument(..., help="One or more APK paths"),
    output_dir: str = typer.Option("./patched", "--output-dir", "-o"),
    model: str = typer.Option("llama3.2", "--model", "-m"),
    no_observe: bool = typer.Option(False, "--no-observe"),
) -> None:
    """Apply the same natural-language patch to many APKs in batch."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    generator = PatchGenerator(model=model)
    table = Table(title="Batch Results")
    table.add_column("APK")
    table.add_column("Plan")
    table.add_column("Confidence")
    table.add_column("Output APK")
    for apk_path in apks:
        try:
            analyzer = APKAnalyzer()
            report = analyzer.decompile(apk_path)
            if not no_observe:
                report = analyzer.observe_runtime(report)
            plan = generator.from_description(description, report)
            pid = _save_plan(plan)
            final = generator.apply_plan(plan, report)
            table.add_row(apk_path, pid, f"{plan.confidence:.2f}", str(final.name))
        except Exception as exc:  # pragma: no cover
            table.add_row(apk_path, "ERROR", "-", str(exc))
    console.print(table)


@app.command()
def gallery(
    import_id: Optional[str] = typer.Option(None, "--import", help="Template ID to import"),
    apk: Optional[str] = typer.Option(None, "--apk", help="Target APK when importing"),
    apply: bool = typer.Option(False, "--apply", help="Apply imported template immediately"),
) -> None:
    """List or import a curated patch template."""
    if import_id:
        if not apk:
            typer.echo("--apk is required when using --import", err=True)
            raise typer.Exit(1)
        analyzer = APKAnalyzer()
        report = analyzer.decompile(apk)
        generator = PatchGenerator()
        plan = generator.import_template(import_id, report)
        console.print(Panel(plan.rationale, title=f"Imported template '{import_id}'"))
        if apply:
            final = generator.apply_plan(plan, report)
            console.print(f"[green]Applied →[/green] {final}")
    else:
        console.print("[bold]Available gallery templates[/bold]")
        for tmpl in list_gallery():
            console.print(f" • [cyan]{tmpl['id']}[/cyan] — {tmpl.get('description', '')}")


@app.command()
def export(
    plan_id: str = typer.Argument(..., help="ID of plan to export"),
    fmt: str = typer.Option("python", "--format", "-f", help="python or json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file path"),
) -> None:
    """Export a saved PatchPlan as a reusable Python script or JSON."""
    plan = _load_plan(plan_id)
    generator = PatchGenerator()
    if output is None:
        output = f"{plan_id}.{fmt if fmt == 'json' else 'py'}"
    generator.export(plan, output, fmt=fmt)
    console.print(f"[green]Exported[/green] {output}")


@app.command()
def explain(
    plan_id: str = typer.Argument(..., help="Plan ID"),
) -> None:
    """Show rationale and modifications for a saved plan."""
    plan = _load_plan(plan_id)
    console.print(Panel(plan.rationale, title=f"Plan {plan_id}"))
    for mod in plan.modifications:
        console.print(f"[bold]{mod.edit_type}[/bold] → {mod.target or mod.params}")


@app.command()
def apply(
    plan_id: str = typer.Option(..., "--plan-id", help="Plan to apply"),
    apk: Optional[str] = typer.Option(None, "--apk", help="Override original APK path"),
    install: bool = typer.Option(False, "--install"),
    launch: bool = typer.Option(False, "--launch"),
) -> None:
    """Re-apply a previously generated plan to an APK."""
    plan = _load_plan(plan_id)
    target_apk = apk or str(plan.apk_path) if hasattr(plan, "apk_path") else None
    if not target_apk:
        typer.echo("APK path must be supplied", err=True)
        raise typer.Exit(1)
    analyzer = APKAnalyzer()
    report = analyzer.decompile(target_apk)
    generator = PatchGenerator()
    final = generator.apply_plan(plan, report)
    console.print(f"[green]Applied plan {plan_id} →[/green] {final}")
    if install:
        builder = APKBuilder()
        builder.install_on_device(
            str(final), report.package_name, report.main_activity, launch=launch
        )


@app.command()
def ui(
    port: int = typer.Option(8501, "--port", help="Streamlit server port"),
) -> None:
    """Launch the interactive Streamlit dashboard."""
    try:
        import streamlit.web.cli as stcli
        args = ["streamlit", "run", str(Path(__file__).parent / "ui" / "app.py"), "--server.port", str(port)]
        sys.argv = args
        stcli.main()
    except ImportError:  # pragma: no cover
        console.print("[red]Streamlit is required for the UI. Install with: pip install -e .[/red]")
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
