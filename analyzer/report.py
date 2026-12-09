"""Turn the result of analyze() into a JSON or Markdown report."""
import json


def to_json(result):
    """Return the analysis result as a pretty-printed JSON string."""
    return json.dumps(result, indent=2, ensure_ascii=False)


def _escape_cell(text):
    """Escape characters that would break a Markdown table cell."""
    return text.replace("|", r"\|").replace("\n", " ")


def to_markdown(result, source):
    """Return the analysis result as a human-readable Markdown report.

    Args:
        result: dict returned by analyze().
        source: name of the analyzed file, shown in the report.
    """
    lines = [
        "# Phishing analysis report",
        "",
        f"- **File:** {source}",
        f"- **Risk level:** {result['level'].upper()} (score: {result['score']})",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No warning signs found.")
    else:
        lines.append("| Rule | Score | Detail |")
        lines.append("|---|---:|---|")
        for finding in result["findings"]:
            lines.append(
                f"| {finding['rule']} | {finding['score']} "
                f"| {_escape_cell(finding['detail'])} |"
            )
    return "\n".join(lines) + "\n"