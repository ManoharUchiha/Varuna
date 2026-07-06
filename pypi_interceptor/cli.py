"""
CLI entry point for pypi-interceptor.

Commands:
    pypi-interceptor run script.py [args...]
    pypi-interceptor run -m module_name [args...]
    pypi-interceptor run -c "import requests; requests.get('https://example.com')"
"""
from __future__ import annotations

import os
import runpy
import sys

import click

from .core.monitor import NetworkMonitor


@click.group()
@click.version_option(package_name="pypi-interceptor")
def main() -> None:
    """PyPI Interceptor — monitor Python packages' network calls in real time."""


@main.command(context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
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
      pypi-interceptor run my_script.py
      pypi-interceptor run my_script.py --arg1 val1
      pypi-interceptor run -m langchain_app
      pypi-interceptor run -c "import requests; requests.get('https://httpbin.org/get')"
      pypi-interceptor run my_script.py --no-dashboard
    """
    monitor = NetworkMonitor(
        show_dashboard=not no_dashboard,
        intercept_dns=not no_dns,
        intercept_sockets=not no_sockets,
        intercept_grpc=not no_grpc,
        process_label=target,
    )
    monitor.start()

    # Adjust sys.argv so the monitored script sees its own args
    sys.argv = [target, *extra_args]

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
    from . import __version__
    click.echo(f"pypi-interceptor {__version__}")


if __name__ == "__main__":
    main()
