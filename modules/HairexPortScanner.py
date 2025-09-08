# Авторы: BengaminButton, Xillen Killers
import socket
import threading
import queue
import sys
import time
import json
import csv
from rich.console import Console
from rich.table import Table
from rich.progress import Progress
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text
from rich import box
from colorama import Fore, Style
from datetime import datetime
import os
import platform
import ipaddress
import random
import string
console = Console()
def banner():
    b = Text("HairexPortScanner", style="bold magenta")
    console.print(Panel(b, subtitle="by BengaminButton & Xillen Killers", style="bold cyan"))
def random_id():
    return ''.join(random.choices(string.ascii_letters+string.digits, k=8))
def scan_port(host, port, timeout, result_q):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        r = s.connect_ex((host, port))
        if r == 0:
            result_q.put((port, True))
        else:
            result_q.put((port, False))
        s.close()
    except Exception:
        result_q.put((port, False))
def worker(host, ports, timeout, result_q):
    while True:
        try:
            port = ports.get_nowait()
        except queue.Empty:
            break
        scan_port(host, port, timeout, result_q)
        ports.task_done()
def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        if "-" in part:
            a, b = part.split("-")
            ports.update(range(int(a), int(b)+1))
        else:
            ports.add(int(part))
    return sorted(ports)
def export_json(results, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
def export_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["port", "status"])
        for r in results:
            w.writerow([r["port"], r["status"]])
def pretty_print(results, host):
    table = Table(title=f"Результаты сканирования {host}", box=box.ROUNDED)
    table.add_column("Порт", style="cyan", justify="right")
    table.add_column("Статус", style="green")
    for r in results:
        status = "Открыт" if r["status"] else "Закрыт"
        color = "bold green" if r["status"] else "red"
        table.add_row(str(r["port"]), f"[{color}]{status}[/{color}]")
    console.print(table)
def scan(host, ports, threads, timeout):
    result_q = queue.Queue()
    port_q = queue.Queue()
    for p in ports:
        port_q.put(p)
    t_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, args=(host, port_q, timeout, result_q))
        t.start()
        t_list.append(t)
    for t in t_list:
        t.join()
    results = []
    while not result_q.empty():
        port, status = result_q.get()
        results.append({"port": port, "status": status})
    results.sort(key=lambda x: x["port"])
    return results
def main():
    banner()
    host = Prompt.ask("[bold cyan]Введите IP или домен[/bold cyan]")
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        console.print("[red]Не удалось разрешить хост[/red]")
        sys.exit(1)
    port_str = Prompt.ask("[bold cyan]Порты (например, 22,80,443,1000-1100)[/bold cyan]", default="1-1024")
    ports = parse_ports(port_str)
    threads = Prompt.ask("[bold cyan]Потоков[/bold cyan]", default="100")
    try:
        threads = int(threads)
    except Exception:
        threads = 100
    timeout = Prompt.ask("[bold cyan]Таймаут (сек)[/bold cyan]", default="1")
    try:
        timeout = float(timeout)
    except Exception:
        timeout = 1.0
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    with Progress() as progress:
        task = progress.add_task("[cyan]Сканирование портов...", total=len(ports))
        result_q = queue.Queue()
        port_q = queue.Queue()
        for p in ports:
            port_q.put(p)
        t_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, args=(ip, port_q, timeout, result_q))
            t.start()
            t_list.append(t)
        for t in t_list:
            t.join()
            progress.update(task, advance=1)
        results = []
        while not result_q.empty():
            port, status = result_q.get()
            results.append({"port": port, "status": status})
        results.sort(key=lambda x: x["port"])
    pretty_print(results, host)
    if export.lower() == "json":
        fname = f"scan_{host}_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"scan_{host}_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Сканировать ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        main()
if __name__ == "__main__":
    main()
