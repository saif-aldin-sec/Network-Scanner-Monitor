
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket
import subprocess
import ipaddress
import csv
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# ==================================
# NETWORK SCANNER & MONITOR
# ==================================

PORTS = [22, 53, 80, 135, 139, 443, 445, 8080, 9100]
TIMEOUT = 0.4
REFRESH = 30

BG = "#111827"
PANEL = "#1F2937"
FG = "#F9FAFB"
BLUE = "#2563EB"
GREEN = "#16A34A"

devices = []
scan_lock = threading.Lock()
monitoring = False

root = tk.Tk()
root.title("Network Scanner & Monitor")
root.geometry("1100x750")
root.configure(bg=BG)

# ==================================
# NETWORK FUNCTIONS
# ==================================

def get_mac_addresses():
    result = {}

    try:
        output = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            errors="ignore"
        )

        pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})"

        for ip, mac in re.findall(pattern, output.stdout):
            result[ip] = mac.replace("-", ":").upper()

    except OSError:
        pass

    return result


def ping_device(ip):
    start = time.perf_counter()

    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "700", str(ip)],
            capture_output=True,
            timeout=2
        )

        if result.returncode == 0:
            return round(
                (time.perf_counter() - start) * 1000, 2
            )

    except (subprocess.TimeoutExpired, OSError):
        pass

    return None


def get_name(ip):
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown"


def get_ports(ip):
    opened = []

    for port in PORTS:
        try:
            with socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            ) as sock:

                sock.settimeout(TIMEOUT)

                if sock.connect_ex((str(ip), port)) == 0:
                    opened.append(port)

        except OSError:
            pass

    return opened


def get_vendor(mac):
    if mac == "Unknown":
        return "Unknown"

    try:
        from mac_vendor_lookup import MacLookup
        return MacLookup().lookup(mac)

    except Exception:
        return "Unknown"


def discover(network_text):

    network = ipaddress.ip_network(
        network_text, strict=False
    )

    if not network.is_private or network.num_addresses > 256:
        raise ValueError(
            "Use a private network with up to 256 addresses."
        )

    hosts = list(network.hosts())
    found = []

    # Discover responding devices
    with ThreadPoolExecutor(max_workers=30) as executor:
        responses = list(executor.map(ping_device, hosts))

    macs = get_mac_addresses()

    for ip, response in zip(hosts, responses):

        if response is None:
            continue

        mac = macs.get(str(ip), "Unknown")

        found.append({
            "ip": str(ip),
            "name": get_name(ip),
            "mac": mac,
            "vendor": get_vendor(mac),
            "ping": response,
            "ports": get_ports(ip)
        })

    return found


# ==================================
# GUI DESIGN
# ==================================

title = tk.Label(
    root,
    text="NETWORK SCANNER & MONITOR",
    bg=BG,
    fg="#38BDF8",
    font=("Arial", 23, "bold")
)
title.pack(pady=20)

panel = tk.Frame(root, bg=PANEL, padx=15, pady=15)
panel.pack(fill="x", padx=20)

tk.Label(
    panel,
    text="Network Address:",
    bg=PANEL,
    fg=FG,
    font=("Arial", 11)
).pack(side="left")

network_entry = tk.Entry(
    panel,
    width=25,
    font=("Arial", 12)
)
network_entry.insert(0, "192.168.1.0/24")
network_entry.pack(side="left", padx=12)

# ==================================
# DEVICE TABLE
# ==================================

columns = (
    "IP Address",
    "Device Name",
    "MAC Address",
    "Vendor",
    "Response Time",
    "Open Ports"
)

table = ttk.Treeview(
    root,
    columns=columns,
    show="headings",
    height=8
)

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Treeview",
    background=PANEL,
    foreground=FG,
    fieldbackground=PANEL,
    rowheight=32
)

style.configure(
    "Treeview.Heading",
    background="#374151",
    foreground="white"
)

for column in columns:
    table.heading(column, text=column)
    table.column(column, width=165, anchor="center")

table.pack(
    fill="both",
    expand=True,
    padx=20,
    pady=20
)

status = tk.Label(
    root,
    text="Ready to scan",
    bg=BG,
    fg=FG,
    font=("Arial", 11)
)
status.pack()

count = tk.Label(
    root,
    text="Found 0 devices",
    bg=BG,
    fg=GREEN,
    font=("Arial", 13, "bold")
)
count.pack(pady=8)


# ==================================
# UPDATE RESULTS
# ==================================

def show_results(results):

    global devices
    devices = results

    table.delete(*table.get_children())

    for device in results:

        ports = ", ".join(
            str(p) for p in device["ports"]
        ) or "None"

        table.insert(
            "",
            "end",
            values=(
                device["ip"],
                device["name"],
                device["mac"],
                device["vendor"],
                str(device["ping"]) + " ms",
                ports
            )
        )

    count.config(
        text=f"Found {len(results)} devices"
    )


# ==================================
# SCAN BUTTON
# ==================================

def scan():

    if not scan_lock.acquire(blocking=False):
        return

    network = network_entry.get().strip()

    def worker():
        try:
            root.after(
                0,
                lambda: status.config(text="Scanning...")
            )

            results = discover(network)

            root.after(
                0,
                lambda: show_results(results)
            )

            root.after(
                0,
                lambda: status.config(text="Scan completed")
            )

        except Exception as error:
            msg = str(error)

            root.after(
                0,
                lambda: messagebox.showerror("Error", msg)
            )

        finally:
            scan_lock.release()

    threading.Thread(
        target=worker,
        daemon=True
    ).start()


# ==================================
# LIVE MONITORING
# ==================================

def live_monitor():

    global monitoring

    if monitoring:
        monitoring = False
        monitor_btn.config(text="Start Live Monitoring")
        status.config(text="Monitoring stopped")
        return

    monitoring = True
    monitor_btn.config(text="Stop Live Monitoring")

    def loop():

        while monitoring:
            scan_lock.acquire()
            try:
                results = discover(network_entry.get().strip())
                root.after(0, lambda r=results: show_results(r))
                root.after(0, lambda: status.config(
                    text="Live monitoring active"
                ))
            except Exception as error:
                msg = str(error)
                root.after(
                    0,
                    lambda m=msg: status.config(text=m)
                )
            finally:
                scan_lock.release()

            for _ in range(REFRESH * 10):
                if not monitoring:
                    break
                time.sleep(0.1)

        root.after(
            0,
            lambda: monitor_btn.config(
                text="Start Live Monitoring"
            )
        )

    threading.Thread(target=loop, daemon=True).start()


# ==================================
# EXPORT CSV
# ==================================

def export_csv():

    if not devices:
        messagebox.showwarning(
            "Warning",
            "No devices found. Run a scan first."
        )
        return

    filename = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV File", "*.csv")],
        initialfile="network_report.csv"
    )

    if not filename:
        return

    try:
        with open(
            filename,
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow(columns)

            for d in devices:
                writer.writerow([
                    d["ip"],
                    d["name"],
                    d["mac"],
                    d["vendor"],
                    d["ping"],
                    ", ".join(map(str, d["ports"]))
                ])

        messagebox.showinfo(
            "Success",
            "CSV report exported successfully!"
        )

    except OSError as error:
        messagebox.showerror("Export Error", str(error))


# ==================================
# BUTTONS
# ==================================

buttons = tk.Frame(root, bg=BG)
buttons.pack(pady=15)

tk.Button(
    buttons,
    text="START SCAN",
    command=scan,
    bg=BLUE,
    fg="white",
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10
).pack(side="left", padx=10)

monitor_btn = tk.Button(
    buttons,
    text="START LIVE MONITORING",
    command=live_monitor,
    bg=GREEN,
    fg="white",
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10
)
monitor_btn.pack(side="left", padx=10)

tk.Button(
    buttons,
    text="EXPORT CSV",
    command=export_csv,
    bg="#7C3AED",
    fg="white",
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10
).pack(side="left", padx=10)


# ==================================
# CLOSE
# ==================================

def close_app():
    global monitoring
    monitoring = False
    root.destroy()


root.protocol("WM_DELETE_WINDOW", close_app)

root.mainloop()
