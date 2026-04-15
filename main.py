# -*- coding: utf-8 -*-
import click
import json
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from checker import check_security_headers

console = Console()

@click.command()
@click.argument("url")
@click.option("--json", "as_json", is_flag=True, help="Output in JSON format (for SIEMs/scripts integration).")
@click.option("--md", "as_md", is_flag=True, help="Output in Markdown format (for reports, Jira, GitLab).")
@click.option("-o", "--output", type=click.Path(), help="Save the result to a file.")
def cli(url, as_json, as_md, output):
    """Professional CLI to audit HTTP security headers."""
    result = check_security_headers(url)

    if "error" in result:
        console.print(f"[bold red]Error:[/bold red] {result['error']}")
        raise click.Abort()

    if as_json:
        content = json.dumps(result, indent=2, ensure_ascii=False)
    elif as_md:
        content = _to_markdown(result)
    else:
        _print_terminal(result)
        return

    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(content)
        console.print(f"Report saved to: {output}")
    else:
        console.print(Markdown(content) if as_md else content)

def _to_markdown(r: dict) -> str:
    lines = [
        f"# Security Header Report",
        f"- **URL:** {r['url']}",
        f"- **Status:** {r['status_code']}",
        f"- **Latency:** {r['response_time_ms']} ms",
        "## Present headers"
    ]
    for h in r["secure_headers_present"]:
        lines.append(f"- {h.replace('✅ ', '')}")
    lines.append("\n## Missing headers")
    for h in r["missing_headers"]:
        lines.append(f"- {h.replace('❌ ', '')}")
    return "\n".join(lines)

def _print_terminal(r: dict):
    console.print(Panel.fit(
        f"[bold cyan]{r['url']}[/bold cyan]\nStatus: {r['status_code']} | Latency: {r['response_time_ms']} ms",
        border_style="blue", padding=(1, 2)
    ))
    console.print("\n[bold green]Present headers:[/bold green]")
    for h in r["secure_headers_present"]:
        console.print(f"  {h}")
    console.print("\n[bold red]Missing headers:[/bold red]")
    for h in r["missing_headers"]:
        console.print(f"  {h}")

if __name__ == "__main__":
    cli()
