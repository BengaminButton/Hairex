import sys
from rich.console import Console
from rich.table import Table
from subprocess import run
console = Console()
MODULES = [
    ("HairexPortScanner", "python modules/HairexPortScanner.py"),
    ("HairexDirBuster", "./modules/HairexDirBuster"),
    ("HairexSubdomainFinder", "python modules/HairexSubdomainFinder.py"),
    ("HairexVulnScanner", "./modules/HairexVulnScanner"),
    ("HairexBruteForcer", "python modules/HairexBruteForcer.py"),
    ("HairexPacketSniffer", "python modules/HairexPacketSniffer.py"),
    ("HairexHashCracker", "python modules/HairexHashCracker.py"),
    ("HairexSQLInjector", "./modules/HairexSQLInjector"),
    ("HairexXSSScanner", "python modules/HairexXSSScanner.py"),
    ("HairexFuzzer", "./modules/HairexFuzzer"),
]
def main():
    table = Table(title="Hairex — Мульти-тул пентестера")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Модуль", style="magenta")
    for idx, (name, _) in enumerate(MODULES, 1):
        table.add_row(str(idx), name)
    console.print(table)
    console.print("[bold green]Выберите модуль (номер):[/bold green]", end=" ")
    try:
        choice = int(input())
        if 1 <= choice <= len(MODULES):
            cmd = MODULES[choice-1][1]
            run(cmd, shell=True)
        else:
            console.print("[red]Неверный выбор[/red]")
    except Exception as e:
        console.print(f"[red]Ошибка: {e}[/red]")
if __name__ == "__main__":
    main()
