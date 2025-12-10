# ================== FIX WINDOWS UTF-8 ==================
import os
import sys

# Эти строки помогают избежать проблем с кодировкой в Windows Terminal
if sys.platform == "win32":
    try:
        os.environ["PYTHONIOENCODING"] = "utf-8"
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception as e:
        pass

# ================== IMPORTS ==================
import regex as re
import requests
import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import Progress, BarColumn, TimeRemainingColumn, TextColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.table import Table

requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)

# ================== CONFIG ==================
console = Console(force_terminal=True, legacy_windows=False)
OUTPUT_FILE = "found_secrets.txt"

# ================== SAFE LOAD PATTERNS (BOM FIXED) ==================
def load_patterns(json_file):
    try:
        with open(json_file, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except Exception as e:
        console.print(f"[bold red]❌ Ошибка загрузки паттернов:[/bold red] {e}")
        return []

    patterns = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "regex" in item:
                patterns.append({
                    "name": item.get("name", "unknown"),
                    "regex": item.get("regex"),
                    "confidence": item.get("confidence", "low")
                })
    elif isinstance(data, dict):
        for name, obj in data.items():
            if isinstance(obj, dict) and "regex" in obj:
                patterns.append({
                    "name": name,
                    "regex": obj.get("regex"),
                    "confidence": obj.get("confidence", "low")
                })
    else:
        console.print("[bold red]❌ Неверный формат JSON-паттернов[/bold red]")
    return patterns

# ================== BANNER (SAFE) ==================
def print_banner():
    banner = """
███████╗███████╗ ██████╗██████╗ ███████╗████████╗
██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
███████╗█████╗  ██║     ██████╔╝█████╗     ██║   
╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║   
███████║███████╗╚██████╗██║  ██║███████╗   ██║   
╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝
"""
    console.print(Panel.fit(banner, title="[bold green]Secret Hunter[/bold green]"))

# ================== COMPILE REGEX ==================
def compile_pattern(pat):
    try:
        pat["compiled"] = re.compile(pat["regex"]) 
        return pat
    except Exception as e:
        console.print(f"[red]Ошибка Regex:[/red] {pat.get('name')} → {e}")
        return None

def check_regexs(patterns, threads=16):
    compiled = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(compile_pattern, p) for p in patterns]
        for f in as_completed(futures):
            r = f.result()
            if r:
                compiled.append(r)
    return compiled

# ================== INPUT LOADERS ==================
def load_urls(file):
    with open(file, "r", encoding="utf-8", errors="ignore") as f:
        return [x.strip() for x in f if x.strip().startswith("http")]

def load_files_from_dir(folder):
    targets = []
    for root, dirs, files in os.walk(folder):
        for file in files:
            if file.lower().endswith((".txt", ".json", ".log", ".js", ".html", ".eml", ".config", ".yml", ".yaml", ".env")):
                targets.append(os.path.join(root, file))
    return targets

def read_file_content(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception as e:
        # console.print(f"[red]Ошибка чтения файла {path}:[/red] {e}") # Закомментировано для чистоты лога
        return ""

# ================== SCAN TEXT ==================
def scan_text(source_name, text, patterns):
    findings = []
    for pat in patterns:
        cregex = pat["compiled"]
        matches = cregex.finditer(text)
        
        clean = set()
        for m in matches:
            # Исправленная логика: берем всю найденную строку
            full_match = m.group(0)
            if full_match:
                clean.add(full_match)

        if clean:
            findings.append((pat["name"], list(clean), pat["confidence"]))
    return source_name, findings


def scan_file_worker(path, patterns):
    text = read_file_content(path)
    return scan_text(path, text, patterns)

# ================== URL WORKER ==================
def check_url(url, timeout, patterns):
    try:
        r = requests.get(url, timeout=timeout, verify=False) 
        if r.ok:
            return scan_text(url, r.text, patterns)
        # else:
            # console.print(f"[yellow]Предупреждение: URL {url} вернул статус {r.status_code}[/yellow]")
    except requests.exceptions.RequestException as e:
        # console.print(f"[red]Ошибка запроса URL {url}:[/red] {e}")
        pass
    return url, []

# ================== SAVE RESULTS ==================
def save_result(source, name, matches, confidence):
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        f.write(f"\n[{confidence.upper()}] {name} @ {source}\n")
        for m in matches:
            f.write(f"  {m}\n")

# ================== MAIN ==================
def main():
    print_banner()

    parser = argparse.ArgumentParser(description="Инструмент для поиска секретов с использованием регулярных выражений.")
    parser.add_argument("-i", "--input", required=True, help="Путь к файлу URL, файлу или директории для сканирования.")
    parser.add_argument("-p", "--patterns", required=True, help="Путь к JSON-файлу с паттернами.")
    parser.add_argument("--mode", choices=["url", "file", "dir"], required=True, help="Режим сканирования: url, file или dir.")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Количество потоков для параллельного выполнения.")
    parser.add_argument("--timeout", type=int, default=8, help="Таймаут для HTTP-запросов (в секундах).")
    args = parser.parse_args()

    patterns = load_patterns(args.patterns)
    patterns = check_regexs(patterns, args.threads)
    
    if not patterns:
        console.print("[bold red]Не удалось загрузить или скомпилировать паттерны. Выход.[/bold red]")
        return

    targets = []
    if args.mode == "url":
        targets = load_urls(args.input)
    elif args.mode == "file":
        targets = [args.input]
    elif args.mode == "dir":
        targets = load_files_from_dir(args.input)

    console.print(f"[cyan]Целей для сканирования загружено:[/cyan] {len(targets)}")
    results = []

    with Progress(
        TextColumn("[bold cyan]Сканирование"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scan", total=len(targets))
        with ThreadPoolExecutor(max_workers=args.threads) as ex:
            futures = []
            for target in targets:
                if args.mode == "url":
                    futures.append(ex.submit(check_url, target, args.timeout, patterns))
                else:
                    futures.append(ex.submit(scan_file_worker, target, patterns))

            for future in as_completed(futures):
                try:
                    source, secrets = future.result()
                    progress.update(task, advance=1)
                    if secrets:
                        results.append((source, secrets))
                except Exception as e:
                    console.print(f"[red]Ошибка выполнения потока: {e}[/red]")

    console.print("\n[bold red]=== РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ ===[/bold red]")

    if not results:
        console.print(Panel.fit("[green]✅ Секретов не найдено[/green]"))
        return

    for source, secrets in results:
        table = Table(title=f"🔑 {source}", show_lines=True)
        table.add_column("Тип")
        table.add_column("Совпадения")
        table.add_column("Уверенность")
        for name, matches, confidence in secrets:
            table.add_row(name, "\n".join(matches), confidence.upper())
            save_result(source, name, matches, confidence)
        console.print(table)

    console.print(f"\n[bold green]✔ Результаты сохранены в {OUTPUT_FILE}[/bold green]")

if __name__ == "__main__":
    main()
