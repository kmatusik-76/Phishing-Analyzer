"""Command line entry point: python -m analyzer <file.eml> [--format json|markdown]"""
import argparse
import sys

from analyzer.loader import load_eml
from analyzer.report import to_json, to_markdown
from analyzer.scoring import analyze


def main(argv=None):
    """Analyze an .eml file and print the report.

    Args:
        argv: list of arguments, e.g. ["mail.eml", "--format", "json"].
            None means: read them from the command line.

    Returns:
        int: exit code, 0 on success, 1 if the file cannot be read.
    """
    parser = argparse.ArgumentParser(
        prog="python -m analyzer",
        description="Static phishing analysis of an .eml file.",
    )
    parser.add_argument("path", help="path to the .eml file")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="report format (default: markdown)",
    )
    args = parser.parse_args(argv)

    try:
        msg = load_eml(args.path)
    except OSError as error:
        print(f"Error: cannot read {args.path}: {error.strerror}", file=sys.stderr)
        return 1

    result = analyze(msg)
    if args.format == "json":
        print(to_json(result))
    else:
        print(to_markdown(result, args.path), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())