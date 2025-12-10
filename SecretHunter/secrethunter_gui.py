import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import subprocess
import os
import sys
import threading
import csv
import winsound

process = None
running = False
total_files = 0
current_files = 0

OUTPUT_TXT = "gui_scan_output.txt"
OUTPUT_CSV = "gui_scan_results.csv"

BG = "#121212"
FG = "#00FF9C"
BTN = "#1E1E1E"
ENTRY = "#222222"


# ================= CORE =================

def run_secrethunter(path):
    global process, running, total_files, current_files

    if not path:
        messagebox.showerror("Ошибка", "Выбери папку!")
        return

    python_path = sys.executable
    script_path = os.path.join(os.getcwd(), "SecretHunter.py")

    if not os.path.exists(script_path):
        messagebox.showerror("Ошибка", "SecretHunter.py не найден!")
        return

    if not os.path.exists("main_patterns.json"):
        messagebox.showerror("Ошибка", "main_patterns.json не найден!")
        return

    total_files = sum(len(files) for _, _, files in os.walk(path))
    current_files = 0
    counter_label.config(text=f"0 / {total_files}")

    output_text.delete(1.0, tk.END)
    secrets_list.delete(1.0, tk.END)
    progress["value"] = 0
    progress["maximum"] = total_files

    command = [
        python_path,
        script_path,
        "-i", path,
        "--mode", "dir",
        "-p", "main_patterns.json",
        "-t", "80"
    ]

    running = True
    button_run.config(state=tk.DISABLED)
    button_stop.config(state=tk.NORMAL)

    def task():
        global process, running

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        with open(OUTPUT_TXT, "w", encoding="utf-8", errors="ignore") as f:
            for line in process.stdout:
                f.write(line)
                output_text.insert(tk.END, line)

                if "@" in line:
                    increment_counter()
                    secrets_list.insert(tk.END, line)
                    check_alert(line)

            stderr = process.stderr.read()
            f.write(stderr)
            output_text.insert(tk.END, stderr)

        export_to_csv()

        running = False
        button_run.config(state=tk.NORMAL)
        button_stop.config(state=tk.DISABLED)

        os.startfile(OUTPUT_CSV)
        messagebox.showinfo("Готово", "✅ Скан завершён\n✅ CSV открыт!")

    threading.Thread(target=task, daemon=True).start()


def check_alert(line):
    if "CRITICAL" in line.upper():
        winsound.Beep(1200, 500)
        messagebox.showwarning("⚠ CRITICAL!", f"Найден критический ключ!\n\n{line}")


def stop_scan():
    global process, running
    if process and running:
        process.terminate()
        running = False
        button_run.config(state=tk.NORMAL)
        button_stop.config(state=tk.DISABLED)
        messagebox.showwarning("Остановлено", "⛔ Скан остановлен!")


def export_to_csv():
    with open(OUTPUT_TXT, encoding="utf-8", errors="ignore") as infile, \
         open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as outfile:

        writer = csv.writer(outfile)
        writer.writerow(["Source", "Type", "Confidence", "Value"])

        source = ""
        for line in infile:
            if "@" in line and "[" in line:
                source = line.strip()

            if line.startswith("  "):
                writer.writerow([source, filter_mode.get(), "HIGH", line.strip()])


def increment_counter():
    global current_files
    current_files += 1
    progress["value"] = current_files
    counter_label.config(text=f"{current_files} / {total_files}")
    root.update_idletasks()


def apply_filter():
    keyword = filter_mode.get().lower()
    secrets_list.delete(1.0, tk.END)

    with open(OUTPUT_TXT, encoding="utf-8", errors="ignore") as f:
        for line in f:
            if keyword == "all" or keyword in line.lower():
                secrets_list.insert(tk.END, line)


def search_results():
    query = search_entry.get().lower()
    secrets_list.tag_remove("found", "1.0", tk.END)

    if not query:
        return

    idx = "1.0"
    while True:
        idx = secrets_list.search(query, idx, nocase=1, stopindex=tk.END)
        if not idx:
            break
        end = f"{idx}+{len(query)}c"
        secrets_list.tag_add("found", idx, end)
        secrets_list.tag_config("found", background="yellow", foreground="black")
        idx = end


def choose_directory():
    directory = filedialog.askdirectory()
    if directory:
        entry_path.delete(0, tk.END)
        entry_path.insert(0, directory)


# ================= GUI =================

root = tk.Tk()
root.title("SecretHunter PRO+")
root.geometry("1400x850")
root.configure(bg=BG)

frame = tk.Frame(root, bg=BG)
frame.pack(padx=10, pady=10, fill="x")

label = tk.Label(frame, text="Папка для сканирования:", bg=BG, fg=FG)
label.pack(anchor="w")

entry_path = tk.Entry(frame, width=80, bg=ENTRY, fg=FG, insertbackground=FG)
entry_path.pack(side="left", fill="x", expand=True)

button_browse = tk.Button(frame, text="Выбрать...", bg=BTN, fg=FG, command=choose_directory)
button_browse.pack(side="left", padx=5)


filter_mode = tk.StringVar(value="all")
filter_frame = tk.Frame(root, bg=BG)
filter_frame.pack()

tk.Radiobutton(filter_frame, text="ВСЁ", variable=filter_mode, value="all", bg=BG, fg=FG).pack(side="left")
tk.Radiobutton(filter_frame, text="PASSWORD", variable=filter_mode, value="password", bg=BG, fg=FG).pack(side="left")
tk.Radiobutton(filter_frame, text="TOKEN", variable=filter_mode, value="token", bg=BG, fg=FG).pack(side="left")
tk.Radiobutton(filter_frame, text="CRYPTO", variable=filter_mode, value="wallet", bg=BG, fg=FG).pack(side="left")

button_filter = tk.Button(root, text="🎯 Применить фильтр", bg=BTN, fg=FG, command=apply_filter)
button_filter.pack(pady=3)


search_frame = tk.Frame(root, bg=BG)
search_frame.pack()

search_entry = tk.Entry(search_frame, width=40, bg=ENTRY, fg=FG, insertbackground=FG)
search_entry.pack(side="left", padx=5)

search_btn = tk.Button(search_frame, text="🔍 Найти", bg=BTN, fg=FG, command=search_results)
search_btn.pack(side="left")


button_run = tk.Button(root, text="▶ Запуск", bg=BTN, fg=FG, command=lambda: run_secrethunter(entry_path.get()))
button_run.pack(pady=5)

button_stop = tk.Button(root, text="■ Стоп", bg=BTN, fg=FG, command=stop_scan, state=tk.DISABLED)
button_stop.pack(pady=5)

counter_label = tk.Label(root, text="0 / 0", bg=BG, fg=FG)
counter_label.pack()

progress = ttk.Progressbar(root, mode="determinate", length=800)
progress.pack(pady=10)

paned = tk.PanedWindow(root, bg=BG)
paned.pack(fill="both", expand=True)

output_text = tk.Text(paned, bg="black", fg="#00ff00")
secrets_list = tk.Text(paned, bg="black", fg="#ff4444")

paned.add(output_text)
paned.add(secrets_list)

root.mainloop()
