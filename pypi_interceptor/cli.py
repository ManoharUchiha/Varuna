"""
CLI entry point for varuna.

Commands:
    varuna run script.py [args...]
    varuna run -m module_name [args...]
    varuna run -c "import requests; requests.get('https://example.com')"
"""
from __future__ import annotations

import os
import runpy
import sys

import click

from . import __version__
from .core.monitor import NetworkMonitor


@click.group()
@click.version_option(__version__, prog_name="varuna")
def main() -> None:
    """Varuna — monitor Python packages' network calls in real time."""


@main.command(context_settings={"ignore_unknown_options": True, "allow_interspersed_args": False})
@click.argument("target", required=True)
@click.argument("extra_args", nargs=-1, type=click.UNPROCESSED)
@click.option("--no-dashboard", is_flag=True, default=False, help="Disable live dashboard (print events to stdout).")
@click.option("--no-dns", is_flag=True, default=False, help="Skip DNS interception.")
@click.option("--no-sockets", is_flag=True, default=False, help="Skip raw socket interception.")
@click.option("--no-grpc", is_flag=True, default=False, help="Skip gRPC interception.")
@click.option("-m", "as_module", is_flag=True, default=False, help="Run target as a module (like python -m).")
@click.option("-c", "as_code", is_flag=True, default=False, help="Run target as a code string.")
def run(
    target: str,
    extra_args: tuple,
    no_dashboard: bool,
    no_dns: bool,
    no_sockets: bool,
    no_grpc: bool,
    as_module: bool,
    as_code: bool,
) -> None:
    """
    Run a Python script/module/code under network monitoring.

    \b
    Examples:
      varuna run my_script.py
      varuna run my_script.py --arg1 val1
      varuna run -m langchain_app
      varuna run -c "import requests; requests.get('https://httpbin.org/get')"
      varuna run --no-dashboard my_script.py
    """
    monitor = NetworkMonitor(
        show_dashboard=not no_dashboard,
        intercept_dns=not no_dns,
        intercept_sockets=not no_sockets,
        intercept_grpc=not no_grpc,
        process_label=target,
    )
    monitor.start()

    # The program sees the arguments and import path that `python` would give it
    sys.argv = ["-c" if as_code else target, *extra_args]
    sys.path.insert(0, "" if as_code or as_module else os.path.dirname(os.path.abspath(target)))

    try:
        if as_code:
            exec(compile(target, "<string>", "exec"), {"__name__": "__main__"})
        elif as_module:
            runpy.run_module(target, run_name="__main__", alter_sys=True)
        else:
            if not os.path.isfile(target):
                click.echo(f"Error: '{target}' is not a file. Use -m for modules or -c for code strings.", err=True)
                sys.exit(1)
            runpy.run_path(target, run_name="__main__")
    except SystemExit as e:
        # Let the monitored script's exit code propagate
        sys.exit(e.code)
    except Exception as exc:
        from rich.console import Console
        Console(stderr=True).print_exception()
        sys.exit(1)
    finally:
        report = monitor.stop()
        report.print_summary()


@main.command()
def version() -> None:
    """Print version information."""
    click.echo(f"varuna {__version__}")


if __name__ == "__main__":
    main()
