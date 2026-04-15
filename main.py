import click
import json
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from checker import check_security_headers

console = Console()

@click.command()
@click.argument("url")
@click.option("--json", "as_json", is_flag=True, help="Salida en formato JSON (integraciÃ³n con SIEMs/scripts).")
@click.option("--md", "as_md", is_flag=True, help="Salida en formato Markdown (reportes, Jira, GitLab).")
@click.option("-o", "--output", type=click.Path(), help="Guarda el resultado en un archivo.")
def cli(url, as_json, as_md, output):
    """CLI profesional para auditar headers de seguridad HTTP."""
    result = check_security_headers(url)

    if "error" in result:
        console.print(f"[bold red]âŒ Error:[/bold red] {result['error']}")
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
        console.print(f"í²¾ Reporte guardado en: {output}")
    else:
        console.print(Markdown(content) if as_md else content)

def _to_markdown(r: dict) -> str:
    lines = [
        f"# í´ Reporte de Seguridad HTTP",
        f"- **URL:** {r['url']}",
        f"- **Status:** {r['status_code']}",
        f"- **Latencia:** {r['response_time_ms']} ms",
        "## âœ… Headers presentes"
    ]
    for h in r["secure_headers_present"]:
        lines.append(f"- {h.replace('âœ… ', '')}")
    lines.append("\n## âŒ Headers faltantes")
    for h in r["missing_headers"]:
        lines.append(f"- {h.replace('âŒ ', '')}")
    return "\n".join(lines)

def _print_terminal(r: dict):
    console.print(Panel.fit(
        f"[bold cyan]í¼ {r['url']}[/bold cyan]\ní³Š Status: {r['status_code']} | â±ï¸ {r['response_time_ms']} ms",
        border_style="blue", padding=(1, 2)
    ))
    console.print("\n[bold green]âœ… Headers presentes:[/bold green]")
    for h in r["secure_headers_present"]:
        console.print(f"  {h}")
    console.print("\n[bold red]âŒ Headers faltantes:[/bold red]")
    for h in r["missing_headers"]:
        console.print(f"  {h}")

if __name__ == "__main__":
    cli()
