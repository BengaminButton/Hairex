import sys
import socket
import threading
import queue
import time
import json
import csv
import requests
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
import random
import string
import dns.resolver
from scapy.all import sniff, IP, TCP, UDP, Raw
import subprocess
import platform
console = Console()
def banner():
    b = Text("Hairex", style="bold magenta")
    console.print(Panel(b, subtitle="by BengaminButton & Xillen Killers", style="bold cyan"))
def random_id():
    return ''.join(random.choices(string.ascii_letters+string.digits, k=8))
def portscanner():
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
    banner()
    host = Prompt.ask("[bold cyan]Введите IP или домен[/bold cyan]")
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        console.print("[red]Не удалось разрешить хост[/red]")
        return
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
        portscanner()
def wifiscanner():
    def list_interfaces():
        try:
            osname = platform.system().lower()
            if osname == "windows":
                out = subprocess.check_output(["netsh","wlan","show","interfaces"], encoding="utf-8", errors="ignore")
                names = []
                for line in out.splitlines():
                    if "Имя" in line or "Name" in line:
                        parts = line.split(":",1)
                        if len(parts)>1:
                            names.append(parts[1].strip())
                return names
            elif osname == "linux":
                out = subprocess.check_output(["nmcli","-t","-f","DEVICE,TYPE","device"], encoding="utf-8", errors="ignore")
                return [l.split(":")[0] for l in out.splitlines() if ":wifi" in l]
            elif osname == "darwin":
                return ["en0","en1"]
            return []
        except Exception:
            return []
    def scan_once(interface):
        osname = platform.system().lower()
        data = []
        try:
            if osname == "windows":
                args = ["netsh","wlan","show","networks","mode=bssid"]
                if interface:
                    args += ["interface", interface]
                out = subprocess.check_output(args, encoding="utf-8", errors="ignore")
                ssid = None
                bssid = None
                channel = None
                signal = None
                security = None
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("SSID"):
                        parts = line.split(":",1)
                        if len(parts)>1:
                            ssid = parts[1].strip()
                    elif line.lower().startswith("bssid"):
                        parts = line.split(":",1)
                        if len(parts)>1:
                            bssid = parts[1].strip()
                    elif line.lower().startswith("signal"):
                        parts = line.split(":",1)
                        if len(parts)>1:
                            signal = parts[1].strip().replace("%","")
                    elif line.lower().startswith("channel"):
                        parts = line.split(":",1)
                        if len(parts)>1:
                            channel = parts[1].strip()
                    elif line.lower().startswith("authentication") or line.lower().startswith("auth"):
                        parts = line.split(":",1)
                        if len(parts)>1:
                            security = parts[1].strip()
                    if ssid and bssid and channel and signal and security:
                        data.append({"ssid": ssid, "bssid": bssid, "channel": channel, "rssi": int(signal), "security": security})
                        bssid = None
                        channel = None
                        signal = None
                        security = None
            elif osname == "linux":
                out = subprocess.check_output(["nmcli","-t","-f","SSID,BSSID,CHAN,SIGNAL,SECURITY","dev","wifi"], encoding="utf-8", errors="ignore")
                for line in out.splitlines():
                    parts = line.split(":")
                    if len(parts)>=5:
                        data.append({"ssid": parts[0], "bssid": parts[1], "channel": parts[2], "rssi": int(parts[3]), "security": parts[4]})
            elif osname == "darwin":
                airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
                out = subprocess.check_output([airport,"-s"], encoding="utf-8", errors="ignore")
                first = True
                for line in out.splitlines():
                    if first:
                        first = False
                        continue
                    cols = line.split()
                    if len(cols)>=5:
                        ssid = cols[0]
                        bssid = cols[1]
                        rssi = cols[2].replace("-","")
                        channel = cols[3]
                        security = " ".join(cols[4:])
                        try:
                            rssi_int = int(rssi)
                        except:
                            rssi_int = 0
                        data.append({"ssid": ssid, "bssid": bssid, "channel": channel, "rssi": rssi_int, "security": security})
        except Exception:
            pass
        return data
    def export_any(path, data):
        if path.endswith(".json"):
            with open(path,"w",encoding="utf-8") as f:
                json.dump(data,f,indent=2)
        elif path.endswith(".csv"):
            with open(path,"w",newline="",encoding="utf-8") as f:
                w=csv.writer(f)
                w.writerow(["ssid","bssid","channel","rssi","security"])
                for n in data:
                    w.writerow([n.get("ssid",""),n.get("bssid",""),n.get("channel",""),n.get("rssi",""),n.get("security","")])
    def pretty_print(data):
        table = Table(title="WiFi Scan", box=box.ROUNDED)
        table.add_column("SSID", style="cyan")
        table.add_column("BSSID", style="magenta")
        table.add_column("Channel", style="yellow")
        table.add_column("RSSI", style="green")
        table.add_column("Security", style="white")
        for n in data:
            table.add_row(str(n.get("ssid","")), str(n.get("bssid","")), str(n.get("channel","")), str(n.get("rssi","")), str(n.get("security","")))
        console.print(table)
    banner()
    ifaces = list_interfaces()
    iface = None
    if ifaces:
        table = Table(title="Интерфейсы WiFi")
        table.add_column("ID", style="cyan")
        table.add_column("Interface", style="magenta")
        for i,name in enumerate(ifaces,1):
            table.add_row(str(i), name)
        console.print(table)
        console.print("[bold green]Выберите интерфейс (номер) или 0 для авто:[/bold green]", end=" ")
        try:
            idx = int(input())
            if 1<=idx<=len(ifaces):
                iface = ifaces[idx-1]
        except Exception:
            pass
    timeout = Prompt.ask("[bold cyan]Длительность сканирования (сек)[/bold cyan]", default="5")
    try:
        timeout = int(timeout)
    except Exception:
        timeout = 5
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    with Progress() as progress:
        task = progress.add_task("[cyan]Сканирование WiFi...", total=timeout)
        agg = []
        for _ in range(timeout):
            agg = scan_once(iface)
            time.sleep(1)
            progress.update(task, advance=1)
    pretty_print(agg)
    if export.lower() in ("json","csv"):
        fname = f"wifi_{random_id()}." + export.lower()
        export_any(fname, agg)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    again = Prompt.ask("[bold cyan]Сканировать ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        wifiscanner()

def dirbuster():
    console.print("[yellow]DirBuster доступен только как отдельный бинарник (Go). Встроить в Python невозможно без переписывания на Python.[/yellow]")

def subdomainfinder():
    def check_subdomain(domain, sub, result_q):
        try:
            fqdn = f"{sub}.{domain}"
            answers = dns.resolver.resolve(fqdn, 'A', lifetime=2)
            if answers:
                result_q.put((fqdn, True))
            else:
                result_q.put((fqdn, False))
        except Exception:
            result_q.put((f"{sub}.{domain}", False))
    def worker(domain, subs, result_q):
        while True:
            try:
                sub = subs.get_nowait()
            except queue.Empty:
                break
            check_subdomain(domain, sub, result_q)
            subs.task_done()
    def export_json(results, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    def export_csv(results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["subdomain", "status"])
            for r in results:
                w.writerow([r["subdomain"], r["status"]])
    def pretty_print(results, domain):
        table = Table(title=f"Результаты поиска поддоменов {domain}", box=box.ROUNDED)
        table.add_column("Поддомен", style="cyan")
        table.add_column("Статус", style="green")
        for r in results:
            status = "Найден" if r["status"] else "Нет ответа"
            color = "bold green" if r["status"] else "red"
            table.add_row(r["subdomain"], f"[{color}]{status}[/{color}]")
        console.print(table)
    banner()
    domain = Prompt.ask("[bold cyan]Введите домен[/bold cyan]")
    wordlist = Prompt.ask("[bold cyan]Wordlist (файл)[/bold cyan]", default="subdomains.txt")
    try:
        with open(wordlist, "r", encoding="utf-8") as f:
            subs = [line.strip() for line in f if line.strip()]
    except Exception:
        console.print("[red]Не удалось открыть wordlist[/red]")
        return
    threads = Prompt.ask("[bold cyan]Потоков[/bold cyan]", default="100")
    try:
        threads = int(threads)
    except Exception:
        threads = 100
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    with Progress() as progress:
        task = progress.add_task("[cyan]Поиск поддоменов...", total=len(subs))
        result_q = queue.Queue()
        sub_q = queue.Queue()
        for s in subs:
            sub_q.put(s)
        t_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, args=(domain, sub_q, result_q))
            t.start()
            t_list.append(t)
        for t in t_list:
            t.join()
            progress.update(task, advance=1)
        results = []
        while not result_q.empty():
            subdomain, status = result_q.get()
            results.append({"subdomain": subdomain, "status": status})
    pretty_print(results, domain)
    if export.lower() == "json":
        fname = f"subs_{domain}_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"subs_{domain}_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Искать ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        subdomainfinder()

def bruteforcer():
    def try_login(url, user, password, result_q):
        try:
            r = requests.post(url, data={"username": user, "password": password}, timeout=3)
            if r.status_code == 200 and "Welcome" in r.text:
                result_q.put((user, password, True))
            else:
                result_q.put((user, password, False))
        except Exception:
            result_q.put((user, password, False))
    def worker(url, users, passwords, result_q):
        while True:
            try:
                user = users.get_nowait()
            except queue.Empty:
                break
            for password in passwords:
                try_login(url, user, password, result_q)
            users.task_done()
    def export_json(results, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    def export_csv(results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["user", "password", "success"])
            for r in results:
                w.writerow([r["user"], r["password"], r["success"]])
    def pretty_print(results, url):
        table = Table(title=f"Результаты перебора {url}", box=box.ROUNDED)
        table.add_column("Пользователь", style="cyan")
        table.add_column("Пароль", style="magenta")
        table.add_column("Успех", style="green")
        for r in results:
            status = "Да" if r["success"] else "Нет"
            color = "bold green" if r["success"] else "red"
            table.add_row(r["user"], r["password"], f"[{color}]{status}[/{color}]")
        console.print(table)
    banner()
    url = Prompt.ask("[bold cyan]URL формы логина[/bold cyan]")
    userlist = Prompt.ask("[bold cyan]Userlist (файл)[/bold cyan]", default="users.txt")
    passlist = Prompt.ask("[bold cyan]Passlist (файл)[/bold cyan]", default="passwords.txt")
    try:
        with open(userlist, "r", encoding="utf-8") as f:
            users = [line.strip() for line in f if line.strip()]
    except Exception:
        console.print("[red]Не удалось открыть userlist[/red]")
        return
    try:
        with open(passlist, "r", encoding="utf-8") as f:
            passwords = [line.strip() for line in f if line.strip()]
    except Exception:
        console.print("[red]Не удалось открыть passlist[/red]")
        return
    threads = Prompt.ask("[bold cyan]Потоков[/bold cyan]", default="50")
    try:
        threads = int(threads)
    except Exception:
        threads = 50
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    with Progress() as progress:
        task = progress.add_task("[cyan]Перебор паролей...", total=len(users)*len(passwords))
        result_q = queue.Queue()
        user_q = queue.Queue()
        for u in users:
            user_q.put(u)
        t_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, args=(url, user_q, passwords, result_q))
            t.start()
            t_list.append(t)
        for t in t_list:
            t.join()
            progress.update(task, advance=1)
        results = []
        while not result_q.empty():
            user, password, success = result_q.get()
            results.append({"user": user, "password": password, "success": success})
    pretty_print(results, url)
    if export.lower() == "json":
        fname = f"brute_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"brute_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Перебор ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        bruteforcer()

def packetsniffer():
    def export_json(results, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    def export_csv(results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["time", "src", "dst", "proto", "len", "info"])
            for r in results:
                w.writerow([r["time"], r["src"], r["dst"], r["proto"], r["len"], r["info"]])
    def pretty_print(results):
        table = Table(title="Сниффинг пакетов", box=box.ROUNDED)
        table.add_column("Время", style="cyan")
        table.add_column("Источник", style="magenta")
        table.add_column("Назначение", style="green")
        table.add_column("Протокол", style="yellow")
        table.add_column("Длина", style="blue")
        table.add_column("Инфо", style="white")
        for r in results:
            table.add_row(r["time"], r["src"], r["dst"], r["proto"], str(r["len"]), r["info"])
        console.print(table)
    def packet_handler(pkt, results):
        try:
            t = datetime.now().strftime("%H:%M:%S")
            src = pkt[IP].src if IP in pkt else "-"
            dst = pkt[IP].dst if IP in pkt else "-"
            proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
            plen = len(pkt)
            info = ""
            if Raw in pkt:
                info = str(pkt[Raw].load)[:40]
            results.append({"time": t, "src": src, "dst": dst, "proto": proto, "len": plen, "info": info})
        except Exception:
            pass
    banner()
    iface = Prompt.ask("[bold cyan]Интерфейс (оставьте пустым для авто)[/bold cyan]", default="")
    count = Prompt.ask("[bold cyan]Сколько пакетов сниффить? (0 = бесконечно)[/bold cyan]", default="0")
    try:
        count = int(count)
    except Exception:
        count = 0
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    results = []
    def sniffer():
        sniff(prn=lambda x: packet_handler(x, results), iface=iface if iface else None, count=count if count > 0 else 0)
    t = threading.Thread(target=sniffer)
    t.start()
    with Progress() as progress:
        task = progress.add_task("[cyan]Сниффинг... (Ctrl+C для остановки)", total=count if count > 0 else 100)
        try:
            while t.is_alive():
                time.sleep(0.5)
                progress.update(task, advance=1)
        except KeyboardInterrupt:
            pass
    t.join()
    pretty_print(results)
    if export.lower() == "json":
        fname = f"sniff_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"sniff_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Сниффить ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        packetsniffer()

def hashcracker():
    def crack_hash(hash_type, hash_value, word, result_q):
        try:
            h = None
            if hash_type == "md5":
                h = hashlib.md5(word.encode()).hexdigest()
            elif hash_type == "sha1":
                h = hashlib.sha1(word.encode()).hexdigest()
            elif hash_type == "sha256":
                h = hashlib.sha256(word.encode()).hexdigest()
            elif hash_type == "sha512":
                h = hashlib.sha512(word.encode()).hexdigest()
            if h and h == hash_value:
                result_q.put((word, True))
            else:
                result_q.put((word, False))
        except Exception:
            result_q.put((word, False))
    def worker(hash_type, hash_value, words, result_q):
        while True:
            try:
                word = words.get_nowait()
            except queue.Empty:
                break
            crack_hash(hash_type, hash_value, word, result_q)
            words.task_done()
    def export_json(results, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    def export_csv(results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["word", "success"])
            for r in results:
                w.writerow([r["word"], r["success"]])
    def pretty_print(results, hash_value):
        table = Table(title=f"Взлом хэша {hash_value}", box=box.ROUNDED)
        table.add_column("Слово", style="cyan")
        table.add_column("Успех", style="green")
        for r in results:
            status = "Да" if r["success"] else "Нет"
            color = "bold green" if r["success"] else "red"
            table.add_row(r["word"], f"[{color}]{status}[/{color}]")
        console.print(table)
    banner()
    hash_type = Prompt.ask("[bold cyan]Тип хэша (md5/sha1/sha256/sha512)[/bold cyan]", default="md5")
    hash_value = Prompt.ask("[bold cyan]Хэш[/bold cyan]")
    wordlist = Prompt.ask("[bold cyan]Wordlist (файл)[/bold cyan]", default="passwords.txt")
    try:
        with open(wordlist, "r", encoding="utf-8") as f:
            words = [line.strip() for line in f if line.strip()]
    except Exception:
        console.print("[red]Не удалось открыть wordlist[/red]")
        return
    threads = Prompt.ask("[bold cyan]Потоков[/bold cyan]", default="50")
    try:
        threads = int(threads)
    except Exception:
        threads = 50
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    with Progress() as progress:
        task = progress.add_task("[cyan]Взлом хэша...", total=len(words))
        result_q = queue.Queue()
        word_q = queue.Queue()
        for w in words:
            word_q.put(w)
        t_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, args=(hash_type, hash_value, word_q, result_q))
            t.start()
            t_list.append(t)
        for t in t_list:
            t.join()
            progress.update(task, advance=1)
        results = []
        while not result_q.empty():
            word, success = result_q.get()
            results.append({"word": word, "success": success})
    pretty_print(results, hash_value)
    if export.lower() == "json":
        fname = f"crack_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"crack_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Взломать ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        hashcracker()

def xssscanner():
    def test_xss(url, param, payload, result_q):
        try:
            params = {param: payload}
            r = requests.get(url, params=params, timeout=3)
            if payload in r.text:
                result_q.put((url, param, True, payload))
            else:
                result_q.put((url, param, False, payload))
        except Exception:
            result_q.put((url, param, False, payload))
    def worker(url, param, payloads, result_q):
        for payload in payloads:
            test_xss(url, param, payload, result_q)
    def export_json(results, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    def export_csv(results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["url", "param", "vuln", "payload"])
            for r in results:
                w.writerow([r["url"], r["param"], r["vuln"], r["payload"]])
    def pretty_print(results, url):
        table = Table(title=f"Результаты XSS-сканирования {url}", box=box.ROUNDED)
        table.add_column("Параметр", style="cyan")
        table.add_column("Уязвим", style="green")
        table.add_column("Payload", style="magenta")
        for r in results:
            status = "Да" if r["vuln"] else "Нет"
            color = "bold green" if r["vuln"] else "red"
            table.add_row(r["param"], f"[{color}]{status}[/{color}]", r["payload"])
        console.print(table)
    banner()
    url = Prompt.ask("[bold cyan]URL для теста[/bold cyan]")
    param = Prompt.ask("[bold cyan]Параметр для теста[/bold cyan]", default="q")
    payloads = ["<script>alert(1)</script>", "'\"><img src=x onerror=alert(1)>", "<svg/onload=alert(1)>", "<iframe src=javascript:alert(1)>"]
    export = Prompt.ask("[bold cyan]Экспорт (json/csv/нет)[/bold cyan]", default="нет")
    threads = Prompt.ask("[bold cyan]Потоков[/bold cyan]", default="10")
    try:
        threads = int(threads)
    except Exception:
        threads = 10
    with Progress() as progress:
        task = progress.add_task("[cyan]XSS-сканирование...", total=len(payloads))
        result_q = queue.Queue()
        t_list = []
        for _ in range(threads):
            t = threading.Thread(target=worker, args=(url, param, payloads, result_q))
            t.start()
            t_list.append(t)
        for t in t_list:
            t.join()
            progress.update(task, advance=1)
        results = []
        while not result_q.empty():
            url, param, vuln, payload = result_q.get()
            results.append({"url": url, "param": param, "vuln": vuln, "payload": payload})
    pretty_print(results, url)
    if export.lower() == "json":
        fname = f"xss_{random_id()}.json"
        export_json(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    elif export.lower() == "csv":
        fname = f"xss_{random_id()}.csv"
        export_csv(results, fname)
        console.print(f"[green]Экспортировано в {fname}[/green]")
    else:
        console.print("[yellow]Экспорт не выбран[/yellow]")
    again = Prompt.ask("[bold cyan]Сканировать ещё? (y/n)[/bold cyan]", default="n")
    if again.lower() == "y":
        xssscanner()

def main():
    banner()
    table = Table(title="Hairex — Мульти-тул пентестера")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Модуль", style="magenta")
    modules = [
        ("Port Scanner", portscanner),
        ("WiFi Scanner", wifiscanner),
        ("DirBuster (Go, отдельный бинарник)", dirbuster),
        ("Subdomain Finder", subdomainfinder),
        ("Brute Forcer", bruteforcer),
        ("Packet Sniffer", packetsniffer),
        ("Hash Cracker", hashcracker),
        ("XSS Scanner", xssscanner),
    ]
    for idx, (name, _) in enumerate(modules, 1):
        table.add_row(str(idx), name)
    console.print(table)
    console.print("[bold green]Выберите модуль (номер):[/bold green]", end=" ")
    try:
        choice = int(input())
        if 1 <= choice <= len(modules):
            modules[choice-1][1]()
        else:
            console.print("[red]Неверный выбор[/red]")
    except Exception as e:
        console.print(f"[red]Ошибка: {e}[/red]")
if __name__ == "__main__":
    while True:
        main()
