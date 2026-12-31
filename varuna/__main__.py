"""Allow `python -m varuna` as an alias for the CLI."""
from pypi_interceptor.cli import main

if __name__ == "__main__":
    main(prog_name="varuna")
