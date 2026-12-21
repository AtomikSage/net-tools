# -*- coding: utf-8 -*-
"""
Net Tools — сетевой центр: DNS-тест, сканер портов, обнаружение устройств,
Wi-Fi анализатор, качество канала, скорость сети, SSL-сертификаты,
IP/WHOIS, Wake-on-LAN. Всё в одном окне: http://localhost:5015
Закрыли вкладку — утилита выключается сама (heartbeat, ~15 сек).
"""
import ctypes
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 5015
HEARTBEAT_TIMEOUT_SEC = 15
last_heartbeat = time.time()

PING_COUNT = 10
PING_TIMEOUT_MS = 1000
TRACE_MAX_HOPS = 15
TRACE_TIMEOUT_MS = 800

WOL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wol_devices.json")

PROVIDERS = [
    {"name": "Cloudflare",        "primary": "1.1.1.1",         "secondary": "1.0.0.1"},
    {"name": "Google",            "primary": "8.8.8.8",         "secondary": "8.8.4.4"},
    {"name": "Quad9",             "primary": "9.9.9.9",         "secondary": "149.112.112.112"},
    {"name": "Yandex",            "primary": "77.88.8.8",       "secondary": "77.88.8.1"},
    {"name": "OpenDNS",           "primary": "208.67.222.222",  "secondary": "208.67.220.220"},
    {"name": "AdGuard",           "primary": "94.140.14.14",    "secondary": "94.140.15.15"},
    {"name": "Comodo Secure",     "primary": "8.26.56.26",      "secondary": "8.20.247.20"},
    {"name": "Level3",            "primary": "4.2.2.1",         "secondary": "4.2.2.2"},
    {"name": "Verisign",          "primary": "64.6.64.6",       "secondary": "64.6.65.6"},
    {"name": "DNS.WATCH",         "primary": "84.200.69.80",    "secondary": "84.200.70.40"},
    {"name": "CleanBrowsing",     "primary": "185.228.168.9",   "secondary": "185.228.169.9"},
    {"name": "ControlD",          "primary": "76.76.2.2",       "secondary": "76.76.10.2"},
    {"name": "SafeDNS",           "primary": "195.46.39.39",    "secondary": "195.46.39.40"},
    {"name": "OpenNIC",           "primary": "94.247.43.254",   "secondary": "94.247.43.253"},
    {"name": "Neustar UltraDNS",  "primary": "156.154.70.1",    "secondary": "156.154.71.1"},
    {"name": "Cloudflare Family", "primary": "1.1.1.3",         "secondary": "1.0.0.3"},
    {"name": "Google (alt)",      "primary": "8.8.4.4",         "secondary": "8.8.8.8"},
    {"name": "Yandex Safe",       "primary": "77.88.8.88",      "secondary": "77.88.8.2"},
    {"name": "AdGuard Family",    "primary": "94.140.14.15",    "secondary": "94.140.15.16"},
    {"name": "Hurricane Electric","primary": "74.82.42.42",     "secondary": "209.51.161.14"},
]

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP-sub", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}

PORT_PRESETS = {
    "top25": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587,
              993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017],
    "web": [80, 443, 8080, 8443, 8000, 8888, 3000, 5000],
    "windows": [135, 139, 445, 3389, 5985, 5986],
}

OUI = {
    "001A2B": "Cisco", "3C5A37": "Cisco", "F80F41": "Cisco",
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "18C086": "TP-Link", "50C7BF": "TP-Link", "C025E9": "TP-Link",
    "1C5F2B": "D-Link", "785476": "D-Link",
    "00E04C": "Realtek", "525400": "QEMU/KVM",
    "080027": "VirtualBox", "005056": "VMware", "000C29": "VMware",
    "00155D": "Hyper-V", "00163E": "Xen",
    "F4F5D8": "Google", "A47733": "Google",
    "3C22FB": "Apple", "A4B197": "Apple", "F0B479": "Apple",
    "AC87A3": "Samsung", "E8508B": "Samsung", "4889E7": "Samsung",
    "F81A67": "Xiaomi", "58B035": "Xiaomi",
    "04D38A": "Huawei", "AC853D": "Huawei",
    "94E70B": "MikroTik", "4C5E0C": "MikroTik", "74DAC1": "MikroTik",
    "DC9FDB": "Ubiquiti", "788A20": "Ubiquiti", "E063DA": "Ubiquiti",
}

# состояния инструментов
dns_job = {"running": False, "results": [], "best": None, "log": [], "applied": ""}
ports_job = {"running": False, "progress": 0, "total": 0, "done": 0, "results": [], "log": [], "error": ""}
lan_job = {"running": False, "progress": 0, "total": 0, "done": 0, "devices": [], "log": [], "error": ""}
quality_job = {"running": False, "host": "", "points": []}
speed_job = {"running": False, "done": False, "got": 0, "total": 0, "elapsed": 0.0,
             "mbps": 0.0, "error": "", "mirror": ""}


def hide_console():
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.user32.ShowWindow(ctypes.windll.kernel32.GetConsoleWindow(), 0)
        except Exception:
            pass


def run_cmd(args, timeout=120):
    r = subprocess.run(args, capture_output=True, text=True, encoding="cp866",
                       errors="replace", timeout=timeout,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return r.returncode, (r.stdout + r.stderr)


def jlog(job, msg):
    job["log"].append(msg)
    job["log"] = job["log"][-300:]


def my_network():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        p = ip.split(".")
        return f"{p[0]}.{p[1]}.{p[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"


# ================= DNS-тест =================

def ping_stats(host):
    _, out = run_cmd(["ping", "-n", str(PING_COUNT), "-w", str(PING_TIMEOUT_MS), host], timeout=60)
    times = [int(t) for t in re.findall(r"(?:время|time)[=<]\s*(\d+)\s*(?:мс|ms)", out, re.IGNORECASE)]
    loss_m = re.search(r"(\d+)%\s*(?:потерь|loss)", out, re.IGNORECASE)
    loss = int(loss_m.group(1)) if loss_m else (0 if times else 100)
    if not times:
        return None, None, None, loss
    return round(sum(times) / len(times)), min(times), max(times), loss


def trace_hops(host):
    _, out = run_cmd(["tracert", "-d", "-h", str(TRACE_MAX_HOPS), "-w", str(TRACE_TIMEOUT_MS), host], timeout=60)
    hops = re.findall(r"^\s*\d+\s", out, re.MULTILINE)
    return len(hops)


def test_provider(prov):
    avg, mn, mx, loss = ping_stats(prov["primary"])
    hops = trace_hops(prov["primary"])
    jlog(dns_job, f"  {prov['name']:<20} пинг {avg if avg is not None else '—'} мс, "
                  f"потери {loss}%, хопов {hops}")
    return {"name": prov["name"], "primary": prov["primary"], "avg": avg,
            "min": mn, "max": mx, "loss": loss, "hops": hops}


def dns_run():
    dns_job.update(running=True, results=[], best=None, log=[], applied="")
    jlog(dns_job, f"Тестирую {len(PROVIDERS)} DNS-провайдеров ({PING_COUNT} пакетов ping + tracert)...")
    results = []
    with ThreadPoolExecutor(max_workers=len(PROVIDERS)) as pool:
        for res in pool.map(test_provider, PROVIDERS):
            results.append(res)
            results.sort(key=lambda x: (x["avg"] is None, x["avg"] or 0, x["loss"]))
            dns_job["results"] = list(results)
    dns_job["best"] = results[0]["name"] if results else None
    if dns_job["best"]:
        jlog(dns_job, f"Лучший: {dns_job['best']} ({results[0]['avg']} мс)")
    dns_job["running"] = False


def active_interface():
    _, out = run_cmd(["powershell", "-NoProfile", "-Command",
                      "(Get-NetAdapter | Where-Object Status -eq 'Up' | "
                      "Sort-Object LinkSpeed -Descending | Select-Object -First 1).Name"])
    name = out.strip().splitlines()
    return name[0].strip() if name and name[0].strip() else None


def dns_apply(provider_name):
    iface = active_interface()
    if not iface:
        return False, "Не найден активный сетевой адаптер."
    if provider_name:
        prov = next((p for p in PROVIDERS if p["name"] == provider_name), None)
        if not prov:
            return False, "Неизвестный провайдер."
        cmds = [
            f"netsh interface ip set dns name='{iface}' static {prov['primary']}",
            f"netsh interface ip add dns name='{iface}' {prov['secondary']} index=2",
            "ipconfig /flushdns",
        ]
        msg = f"DNS {prov['name']} ({prov['primary']} / {prov['secondary']}) установлен для «{iface}»."
    else:
        cmds = [f"netsh interface ip set dns name='{iface}' dhcp", "ipconfig /flushdns"]
        msg = f"DNS сброшен на автоматический (DHCP) для «{iface}»."
    # выполняем с правами администратора через отдельный elevated-процесс
    ps = "; ".join(cmds) + "; exit $LASTEXITCODE"
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="nt_dns_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(ps)
        run_cmd(["powershell", "-NoProfile", "-Command",
                 f"Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{path}' "
                 "-Verb RunAs -Wait"], timeout=120)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return True, msg + " Кэш DNS очищен."


# ================= сканер портов =================

def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    ports = {p for p in ports if 1 <= p <= 65535}
    if not ports:
        raise ValueError("Нет ни одного корректного порта")
    if len(ports) > 10000:
        raise ValueError("Слишком много портов (максимум 10000)")
    return sorted(ports)


def resolve_targets(text):
    text = text.strip()
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        hosts = [str(ip) for ip in net.hosts()]
        if len(hosts) > 1024:
            raise ValueError("Слишком большая подсеть (максимум /22)")
        return hosts
    try:
        ipaddress.ip_address(text)
        return [text]
    except ValueError:
        pass
    return [socket.gethostbyname(text)]


def scan_port(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def ports_run(target_text, ports):
    ports_job.update(running=True, results=[], log=[], error="", done=0, progress=0)
    try:
        targets = resolve_targets(target_text)
    except Exception as exc:
        ports_job["error"] = f"Не удалось разобрать цель: {exc}"
        ports_job["running"] = False
        return
    jobs = [(ip, p) for ip in targets for p in ports]
    ports_job["total"] = len(jobs)
    jlog(ports_job, f"Целей: {len(targets)}, портов на цель: {len(ports)}, всего проверок: {len(jobs)}")
    found = {}
    with ThreadPoolExecutor(max_workers=200) as pool:
        futures = {pool.submit(scan_port, ip, p, 0.8 if len(jobs) < 300 else 0.5): (ip, p) for ip, p in jobs}
        for fut in as_completed(futures):
            ip, p = futures[fut]
            ports_job["done"] += 1
            ports_job["progress"] = round(ports_job["done"] * 100 / ports_job["total"])
            try:
                if fut.result():
                    found.setdefault(ip, []).append(p)
            except Exception:
                pass
    results = []
    for ip in targets:
        open_ports = sorted(found.get(ip, []))
        if not open_ports:
            continue
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = ""
        results.append({"ip": ip, "host": host,
                        "ports": [{"port": p, "service": SERVICES.get(p, "")} for p in open_ports]})
    ports_job["results"] = results
    total_open = sum(len(r["ports"]) for r in results)
    jlog(ports_job, f"Готово: хостов с открытыми портами — {len(results)}, открытых портов — {total_open}")
    ports_job["running"] = False


def ports_csv():
    import csv
    import io as _io
    buf = _io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["IP", "Имя хоста", "Порт", "Сервис"])
    for h in ports_job["results"]:
        for p in h["ports"]:
            w.writerow([h["ip"], h["host"], p["port"], p["service"]])
    return buf.getvalue().encode("utf-8-sig")


# ================= кто в сети =================

def ping_once(ip):
    _, out = run_cmd(["ping", "-n", "1", "-w", "400", ip], timeout=5)
    m = re.search(r"(?:время|time)[=<]\s*(\d+)\s*(?:мс|ms)", out, re.IGNORECASE)
    return int(m.group(1)) if m else None


def arp_table():
    _, out = run_cmd(["arp", "-a"])
    table = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F-:]+)", out):
        table[m.group(1)] = m.group(2).replace("-", "").upper()
    return table


def lan_run(cidr):
    lan_job.update(running=True, devices=[], log=[], error="", done=0, progress=0)
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = [str(ip) for ip in net.hosts()]
        if len(hosts) > 1024:
            raise ValueError("Слишком большая подсеть (максимум /22)")
    except ValueError as exc:
        lan_job["error"] = f"Некорректная подсеть: {exc}"
        lan_job["running"] = False
        return
    lan_job["total"] = len(hosts)
    jlog(lan_job, f"Сканирую {cidr} — {len(hosts)} адресов...")
    alive = []
    with ThreadPoolExecutor(max_workers=100) as pool:
        futures = {pool.submit(ping_once, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            lan_job["done"] += 1
            lan_job["progress"] = round(lan_job["done"] * 100 / lan_job["total"])
            ms = fut.result()
            if ms is not None:
                alive.append((ip, ms))
    jlog(lan_job, f"Откликнулось устройств: {len(alive)}. Читаю ARP и имена...")
    macs = arp_table()

    def hostname(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""

    devices = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        names = dict(zip([ip for ip, _ in alive], pool.map(hostname, [ip for ip, _ in alive])))
    for ip, ms in sorted(alive, key=lambda x: [int(p) for p in x[0].split(".")]):
        mac = macs.get(ip, "")
        devices.append({"ip": ip, "host": names.get(ip, ""), "mac": mac,
                        "vendor": OUI.get(mac[:6], "") if mac else "", "ms": ms})
    lan_job["devices"] = devices
    jlog(lan_job, f"Готово: найдено {len(devices)} устройств")
    lan_job["running"] = False


# ================= Wi-Fi =================

def wifi_scan():
    code, out = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=30)
    if "wireless interface" in out.lower() or "беспроводн" in out.lower() and "не" in out.lower():
        if code != 0:
            return None, "Wi-Fi адаптер не найден или выключен"
    networks = []
    cur = None
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"SSID\s+\d+\s*:\s*(.*)$", line, re.IGNORECASE)
        if m:
            cur = {"ssid": m.group(1).strip(), "bssids": []}
            networks.append(cur)
            continue
        m = re.match(r"BSSID\s+\d+\s*:\s*([0-9a-fA-F:]+)", line, re.IGNORECASE)
        if m and cur is not None:
            cur["bssids"].append({"mac": m.group(1), "signal": None, "channel": None})
            continue
        m = re.match(r"(?:Сигнал|Signal)\s*:\s*(\d+)%", line, re.IGNORECASE)
        if m and cur is not None and cur["bssids"]:
            cur["bssids"][-1]["signal"] = int(m.group(1))
            continue
        m = re.match(r"(?:Канал|Channel)\s*:\s*(\d+)", line, re.IGNORECASE)
        if m and cur is not None and cur["bssids"]:
            cur["bssids"][-1]["channel"] = int(m.group(1))
    networks = [n for n in networks if n["ssid"] and n["bssids"]]
    # загруженность каналов 2.4 ГГц
    channels = {}
    for n in networks:
        for b in n["bssids"]:
            ch = b["channel"]
            if ch and ch <= 14:
                channels[ch] = channels.get(ch, 0) + 1
    return {"networks": networks, "channels": channels}, None


# ================= Wake-on-LAN =================

def wol_load():
    try:
        with open(WOL_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return []


def wol_save(devices):
    with open(WOL_FILE, "w", encoding="utf-8") as fh:
        json.dump(devices, fh, ensure_ascii=False, indent=2)


def wol_valid_mac(mac):
    return re.fullmatch(r"[0-9A-Fa-f]{2}([-:]?[0-9A-Fa-f]{2}){5}", mac or "") is not None


def wol_wake(mac):
    mac_clean = re.sub(r"[-:]", "", mac)
    packet = bytes.fromhex("FF" * 6 + mac_clean * 16)
    sent = 0
    for broadcast in ("255.255.255.255",):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sent += s.sendto(packet, (broadcast, 9))
    return sent


# ================= качество канала =================

def quality_loop(host):
    quality_job["points"] = []
    while quality_job["running"] and len(quality_job["points"]) < 300:
        quality_job["points"].append(ping_once(host))
        time.sleep(1)
    quality_job["running"] = False


# ================= скорость сети =================

SPEED_CHUNK = 50 * 1024 * 1024  # Cloudflare отдаёт максимум ~50 МБ за запрос
SPEED_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/126.0 Safari/537.36"}
SPEED_FALLBACKS = (
    ("Cachefly", "http://cachefly.cachefly.net/100mb.test", 100 * 1024 * 1024),
    ("Selectel", "https://speedtest.selectel.ru/100MB", 100 * 1024 * 1024),
)


def speed_run(mb):
    speed_job.update(running=True, done=False, got=0, total=mb * 1024 * 1024,
                     elapsed=0.0, mbps=0.0, error="", mirror="")
    t_start = time.time()

    def stream(url):
        req = urllib.request.Request(url, headers=SPEED_UA)
        with urllib.request.urlopen(req, timeout=120) as r:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                speed_job["got"] += len(chunk)
                dt = time.time() - t_start
                if dt > 0.05:
                    speed_job["elapsed"] = round(dt, 1)
                    speed_job["mbps"] = round(speed_job["got"] * 8 / dt / 1_000_000, 1)

    try:
        remaining = mb * 1024 * 1024
        while remaining > 0:
            size = min(remaining, SPEED_CHUNK)
            stream(f"https://speed.cloudflare.com/__down?bytes={size}")
            remaining -= size
        speed_job["mirror"] = "Cloudflare"
    except Exception as exc:
        # Cloudflare недоступен — пробуем запасные зеркала (по 100 МБ)
        ok = False
        for name, url, size in SPEED_FALLBACKS:
            try:
                speed_job["got"] = 0
                speed_job["total"] = size
                stream(url)
                speed_job["mirror"] = name
                ok = True
                break
            except Exception:
                continue
        if not ok:
            speed_job["error"] = f"Все зеркала недоступны: {str(exc)[:150]}"
    speed_job["running"] = False
    speed_job["done"] = True


# ================= SSL-сертификат =================

def ssl_lookup(host, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                cipher = ss.cipher()
                tls_ver = ss.version()
    except ssl.SSLCertVerificationError as exc:
        return None, f"Проблема с сертификатом: {exc}"
    except Exception as exc:
        return None, f"TLS-подключение не удалось: {exc}"
    not_after = cert.get("notAfter", "")
    days = None
    try:
        days = int((time.mktime(time.strptime(not_after, "%b %d %H:%M:%S %Y %Z")) - time.time()) / 86400)
    except Exception:
        pass
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"][:12]
    return {"subject": subject.get("commonName", "?"),
            "issuer": issuer.get("organizationName", "?"),
            "issuer_cn": issuer.get("commonName", "?"),
            "not_after": not_after, "days": days, "sans": sans,
            "tls": tls_ver or "", "cipher": cipher[0] if cipher else ""}, None


# ================= IP-инфо / WHOIS =================

def http_json(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "net-tools"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def ipinfo_lookup(ip):
    url = f"https://ipinfo.io/{ip}/json" if ip else "https://ipinfo.io/json"
    try:
        d = http_json(url)
    except Exception as exc:
        return None, f"Не удалось получить данные: {exc}"
    if d.get("bogon") or not d.get("ip"):
        return None, "Приватный/серый адрес — геоданных нет"
    return d, None


def whois_lookup(query):
    def ask(server, q, timeout=10):
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall((q + "\r\n").encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 20000:
                    break
        return data.decode("utf-8", "replace")

    try:
        first = ask("whois.iana.org", query)
        refer = ""
        for line in first.splitlines():
            if line.lower().startswith("refer:"):
                refer = line.split(":", 1)[1].strip()
                break
        detailed = ask(refer, query) if refer else first
    except OSError as exc:
        return None, f"WHOIS не удался: {exc}"
    keys = ("domain name", "registrar", "creation", "updated", "expir", "name server",
            "orgname", "netname", "country", "descr", "status", "sponsoring", "netrange", "cidr")
    keep = []
    for line in detailed.splitlines():
        if ":" in line and any(line.lower().startswith(k) for k in keys):
            keep.append(line.strip())
    text = "\n".join(dict.fromkeys(keep))[:3000]
    return {"text": text if text else detailed[:2000]}, None


# ================= HTML =================

HTML = r"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Net Tools — сетевой центр</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; font-family:'Segoe UI',system-ui,sans-serif; }
  body { min-height:100vh; background: radial-gradient(1200px 600px at 20% 10%, #1b2a4a 0%, #0d1117 55%); color:#e6edf3; display:flex; }
  aside { width:230px; min-height:100vh; padding:24px 14px; background:rgba(13,17,23,.7); border-right:1px solid #30363d; position:sticky; top:0; }
  aside h2 { font-size:16px; color:#79c0ff; margin-bottom:18px; padding:0 8px; }
  .nav { display:flex; flex-direction:column; gap:4px; }
  .nav button { text-align:left; padding:11px 14px; background:transparent; border:none; border-radius:10px; color:#c9d1d9; font-size:14px; cursor:pointer; transition:.15s; }
  .nav button:hover { background:rgba(31,111,235,.12); }
  .nav button.active { background:rgba(31,111,235,.22); color:#79c0ff; font-weight:600; }
  .nav .sep { font-size:11px; color:#8b949e; text-transform:uppercase; letter-spacing:1px; margin:14px 8px 4px; }
  main { flex:1; padding:24px; max-width:960px; }
  .card { background:rgba(22,27,34,.92); border:1px solid #30363d; border-radius:16px; padding:24px; box-shadow:0 20px 60px rgba(0,0,0,.5); margin-bottom:16px; }
  h1 { font-size:20px; color:#79c0ff; margin-bottom:4px; }
  .sub { color:#8b949e; font-size:13px; margin-bottom:18px; }
  label { font-size:12px; color:#8b949e; text-transform:uppercase; letter-spacing:.5px; display:block; margin-bottom:6px; }
  input[type=text] { width:100%; padding:9px 12px; background:#0d1117; border:1px solid #30363d; border-radius:8px; color:#e6edf3; font-size:14px; font-family:Consolas,monospace; margin-bottom:12px; }
  input[type=text]:focus { outline:none; border-color:#388bfd; }
  .row2 { display:flex; gap:10px; }
  .row2 > div { flex:1; }
  button.go { padding:11px 22px; border:none; border-radius:10px; font-size:14px; font-weight:600; cursor:pointer; color:#fff; background:linear-gradient(135deg,#1f6feb,#388bfd); transition:.15s; margin-right:8px; }
  button.go:hover:not(:disabled) { background:linear-gradient(135deg,#388bfd,#58a6ff); }
  button.go:disabled { opacity:.5; cursor:not-allowed; }
  button.ghost { padding:11px 18px; background:#21262d; border:1px solid #30363d; border-radius:10px; color:#c9d1d9; font-size:14px; cursor:pointer; margin-right:8px; }
  button.ghost:hover { background:#30363d; }
  .bar { height:6px; background:#21262d; border-radius:3px; overflow:hidden; margin:14px 0; display:none; }
  .bar > div { height:100%; background:linear-gradient(90deg,#1f6feb,#58a6ff); width:0%; transition:width .2s; }
  .log { background:#010409; border:1px solid #30363d; border-radius:8px; padding:12px; font-family:Consolas,monospace; font-size:12px; color:#7ee787; max-height:140px; overflow:auto; white-space:pre-wrap; margin-top:14px; }
  table { width:100%; border-collapse:collapse; font-size:13.5px; margin-top:14px; }
  th { text-align:left; color:#8b949e; font-weight:600; font-size:11.5px; text-transform:uppercase; letter-spacing:.5px; padding:8px 6px; border-bottom:1px solid #30363d; }
  td { padding:8px 6px; border-bottom:1px solid #21262d; font-family:Consolas,monospace; }
  tr.best td { background:rgba(46,160,67,.12); }
  .good { color:#3fb950; } .mid { color:#d29922; } .bad { color:#f85149; }
  td button { padding:5px 12px; font-size:12.5px; background:#21262d; border:1px solid #30363d; color:#c9d1d9; border-radius:7px; cursor:pointer; }
  td button:hover { border-color:#58a6ff; color:#fff; }
  .pill { display:inline-block; padding:3px 10px; margin:6px 6px 0 0; border-radius:999px; font-size:12.5px; background:rgba(46,160,67,.15); color:#3fb950; border:1px solid rgba(46,160,67,.35); font-family:Consolas,monospace; }
  .host { border:1px solid #30363d; border-radius:10px; padding:12px 14px; margin-top:10px; }
  .host h3 { font-size:15px; font-family:Consolas,monospace; }
  .host .name { color:#8b949e; font-size:13px; margin-left:8px; }
  .err { color:#f85149; font-size:14px; margin-top:10px; }
  .empty { color:#8b949e; font-size:14px; text-align:center; padding:18px; }
  .preset { padding:5px 12px; background:#21262d; border:1px solid #30363d; border-radius:999px; font-size:13px; color:#c9d1d9; cursor:pointer; }
  .preset:hover { border-color:#388bfd; }
  .banner { margin-top:12px; padding:11px 14px; border-radius:10px; font-size:14px; display:none; }
  .chanbar { display:flex; align-items:flex-end; gap:6px; height:90px; margin-top:14px; }
  .chanbar .col { flex:1; display:flex; flex-direction:column; align-items:center; gap:4px; }
  .chanbar .colbar { width:100%; border-radius:4px 4px 0 0; background:linear-gradient(180deg,#388bfd,#1f6feb); min-height:3px; }
  .chanbar .lab { font-size:11px; color:#8b949e; font-family:Consolas,monospace; }
  .sig { font-family:Consolas,monospace; }
  .devrow button { padding:5px 12px; font-size:12.5px; background:#21262d; border:1px solid #30363d; color:#c9d1d9; border-radius:7px; cursor:pointer; margin-right:6px; }
  .online { color:#3fb950; } .offline { color:#8b949e; }
  section { display:none; } section.active { display:block; }
</style></head><body>
<aside>
  <h2>🛰 Net Tools</h2>
  <div class="nav">
    <div class="sep">Диагностика</div>
    <button class="active" data-t="dns" onclick="show('dns')">⚡ DNS-тест</button>
    <button data-t="ports" onclick="show('ports')">🔌 Сканер портов</button>
    <button data-t="lan" onclick="show('lan')">🖥 Кто в сети</button>
    <button data-t="wifi" onclick="show('wifi')">📶 Wi-Fi анализ</button>
    <button data-t="quality" onclick="show('quality')">📈 Качество канала</button>
    <button data-t="speed" onclick="show('speed')">🚀 Скорость сети</button>
    <div class="sep">Информация</div>
    <button data-t="ssl" onclick="show('ssl')">🔒 SSL-сертификат</button>
    <button data-t="ipinfo" onclick="show('ipinfo')">🌍 IP / WHOIS</button>
    <div class="sep">Управление</div>
    <button data-t="wol" onclick="show('wol')">⏰ Wake-on-LAN</button>
  </div>
</aside>
<main>

<!-- ================= DNS ================= -->
<section id="dns" class="active">
<div class="card">
  <h1>DNS-тест</h1>
  <div class="sub">Проверяет 20 публичных DNS: ping (10 пакетов) + tracert. Лучший можно установить одной кнопкой.</div>
  <button class="go" id="dns-go" onclick="dnsStart()">Найти лучший DNS</button>
  <button class="ghost" onclick="dnsApply('')">Вернуть DHCP</button>
  <div class="banner" id="dns-banner"></div>
  <div id="dns-out"></div>
  <div class="log" id="dns-log">Готов к работе.&#10;</div>
</div>
</section>

<!-- ================= PORTS ================= -->
<section id="ports">
<div class="card">
  <h1>Сканер портов</h1>
  <div class="sub">Хост, имя или подсеть CIDR. Параллельно до 200 потоков.</div>
  <label>Цель</label>
  <input type="text" id="ports-target" value="127.0.0.1">
  <label>Порты (через запятую, диапазоны 1-1024)</label>
  <input type="text" id="ports-list" value="21,22,23,25,53,80,110,135,139,143,443,445,3389,8080">
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
    <span class="preset" onclick="portsPreset('top25')">Top-25</span>
    <span class="preset" onclick="portsPreset('web')">Веб</span>
    <span class="preset" onclick="portsPreset('windows')">Windows</span>
    <span class="preset" onclick="portsPreset('1-1024')">1–1024</span>
  </div>
  <button class="go" id="ports-go" onclick="portsStart()">Сканировать</button>
  <button class="ghost" onclick="window.location='/api/ports/csv'">Экспорт CSV</button>
  <div class="err" id="ports-err"></div>
  <div class="bar" id="ports-bar"><div id="ports-barfill"></div></div>
  <div class="log" id="ports-log">Готов к работе.&#10;</div>
  <div id="ports-out"></div>
</div>
</section>

<!-- ================= LAN ================= -->
<section id="lan">
<div class="card">
  <h1>Кто в сети</h1>
  <div class="sub">Ping подсети + ARP + имена + производитель по MAC.</div>
  <label>Подсеть (CIDR)</label>
  <input type="text" id="lan-cidr" value="">
  <button class="go" id="lan-go" onclick="lanStart()">Сканировать сеть</button>
  <div class="err" id="lan-err"></div>
  <div class="bar" id="lan-bar"><div id="lan-barfill"></div></div>
  <div class="log" id="lan-log">Готов к работе.&#10;</div>
  <div id="lan-out"></div>
</div>
</section>

<!-- ================= WIFI ================= -->
<section id="wifi">
<div class="card">
  <h1>Wi-Fi анализатор</h1>
  <div class="sub">Сети вокруг: SSID, сигнал, каналы. Загруженность каналов 2.4 ГГц.</div>
  <button class="go" onclick="wifiScan()">Сканировать эфир</button>
  <div class="err" id="wifi-err"></div>
  <div id="wifi-out"></div>
</div>
</section>

<!-- ================= QUALITY ================= -->
<section id="quality">
<div class="card">
  <h1>Качество канала</h1>
  <div class="sub">Непрерывный ping: задержка, потери и джиттер в реальном времени.</div>
  <label>Хост</label>
  <input type="text" id="quality-host" value="1.1.1.1">
  <button class="go" id="quality-go" onclick="qualityStart()">Старт</button>
  <button class="ghost" onclick="qualityStop()">Стоп</button>
  <div class="err" id="quality-err"></div>
  <div id="quality-stats"></div>
  <canvas id="quality-chart" width="880" height="180" style="width:100%;margin-top:14px;background:#010409;border:1px solid #30363d;border-radius:8px"></canvas>
</div>
</section>

<!-- ================= SPEED ================= -->
<section id="speed">
<div class="card">
  <h1>Скорость сети</h1>
  <div class="sub">Замер download-скорости через ближайший узел Cloudflare.</div>
  <label>Размер теста (МБ)</label>
  <input type="text" id="speed-mb" value="25">
  <button class="go" id="speed-go" onclick="speedStart()">Измерить</button>
  <div class="err" id="speed-err"></div>
  <div class="bar" id="speed-bar" style="display:block"><div id="speed-barfill"></div></div>
  <div id="speed-out"></div>
</div>
</section>

<!-- ================= SSL ================= -->
<section id="ssl">
<div class="card">
  <h1>SSL-сертификат</h1>
  <div class="sub">Издатель, срок действия, SAN, версия TLS — любой хост:порт.</div>
  <div class="row2">
    <div><label>Хост</label><input type="text" id="ssl-host" value="github.com"></div>
    <div><label>Порт</label><input type="text" id="ssl-port" value="443"></div>
  </div>
  <button class="go" onclick="sslCheck()">Проверить</button>
  <div class="err" id="ssl-err"></div>
  <div id="ssl-out"></div>
</div>
</section>

<!-- ================= IPINFO ================= -->
<section id="ipinfo">
<div class="card">
  <h1>IP / WHOIS</h1>
  <div class="sub">Геолокация и провайдер по IP, WHOIS домена или адреса. Пустое поле — ваш внешний IP.</div>
  <label>IP или домен</label>
  <input type="text" id="ipinfo-q" placeholder="8.8.8.8 или example.com">
  <button class="go" onclick="ipInfo()">IP-инфо</button>
  <button class="ghost" onclick="whoisLookup()">WHOIS</button>
  <div class="err" id="ipinfo-err"></div>
  <div id="ipinfo-out"></div>
</div>
</section>

<!-- ================= WOL ================= -->
<section id="wol">
<div class="card">
  <h1>Wake-on-LAN</h1>
  <div class="sub">Разбудить компьютер по сети. Устройства сохраняются между запусками.</div>
  <div class="row2">
    <div><label>Имя устройства</label><input type="text" id="wol-name" placeholder="Домашний ПК"></div>
    <div><label>MAC-адрес</label><input type="text" id="wol-mac" placeholder="AA:BB:CC:DD:EE:FF"></div>
  </div>
  <button class="go" onclick="wolAdd()">Добавить</button>
  <button class="ghost" onclick="wolCheckAll()">Проверить всех</button>
  <div class="err" id="wol-err"></div>
  <div id="wol-out"></div>
</div>
</section>

</main>
<script>
function show(id){
  document.querySelectorAll('section').forEach(s => s.classList.toggle('active', s.id === id));
  document.querySelectorAll('.nav button').forEach(b => b.classList.toggle('active', b.dataset.t === id));
  if(id === 'lan' && !document.getElementById('lan-cidr').value){ lanInit(); }
  if(id === 'wol'){ wolList(); }
}
setInterval(()=>fetch('/api/heartbeat'), 3000);

/* ---------- DNS ---------- */
function dnsCls(ms){ if(ms===null) return 'bad'; if(ms<25) return 'good'; if(ms<60) return 'mid'; return 'bad'; }
async function dnsStart(){
  document.getElementById('dns-go').disabled = true;
  document.getElementById('dns-out').innerHTML = '';
  document.getElementById('dns-log').textContent = '';
  await fetch('/api/dns/start', {method:'POST'});
  dnsPoll();
}
async function dnsApply(name){
  const r = await (await fetch('/api/dns/apply', {method:'POST', body:name})).json();
  const b = document.getElementById('dns-banner');
  b.style.display = 'block'; b.textContent = r.message;
  b.style.background = r.ok ? '#264b2e' : '#5a2e2e';
}
async function dnsPoll(){
  const r = await (await fetch('/api/dns/status')).json();
  document.getElementById('dns-log').textContent = r.log.join('\n');
  document.getElementById('dns-log').scrollTop = 1e9;
  if(r.results.length){
    let h = '<table><tr><th>Провайдер</th><th>DNS</th><th>Ср. пинг</th><th>Мин/Макс</th><th>Потери</th><th>Хопов</th><th></th></tr>';
    for(const x of r.results){
      const best = (x.name === r.best) ? ' class="best"' : '';
      const star = (x.name === r.best) ? ' ⭐' : '';
      h += `<tr${best}><td>${x.name}${star}</td><td>${x.primary}</td><td class="${dnsCls(x.avg)}">${x.avg===null?'—':x.avg+' мс'}</td><td>${x.min===null?'—':x.min+' / '+x.max}</td><td>${x.loss}%</td><td>${x.hops??'—'}</td><td><button onclick="dnsApply('${x.name}')">Установить</button></td></tr>`;
    }
    document.getElementById('dns-out').innerHTML = h + '</table>';
  }
  if(r.running){ setTimeout(dnsPoll, 800); } else { document.getElementById('dns-go').disabled = false; }
}

/* ---------- PORTS ---------- */
const PRESETS = %PRESETS%;
function portsPreset(name){
  const el = document.getElementById('ports-list');
  el.value = (name === '1-1024') ? '1-1024' : PRESETS[name].join(',');
}
let portsTimer = null;
async function portsStart(){
  const target = document.getElementById('ports-target').value.trim();
  const ports = document.getElementById('ports-list').value.trim();
  document.getElementById('ports-err').textContent = '';
  const r = await fetch('/api/ports/scan', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({target, ports})});
  const j = await r.json();
  if(j.error){ document.getElementById('ports-err').textContent = j.error; return; }
  document.getElementById('ports-go').disabled = true;
  document.getElementById('ports-bar').style.display = 'block';
  portsTimer = setInterval(portsPoll, 500);
}
async function portsPoll(){
  const r = await (await fetch('/api/ports/status')).json();
  document.getElementById('ports-barfill').style.width = r.progress + '%';
  document.getElementById('ports-log').textContent = r.log.join('\n');
  document.getElementById('ports-log').scrollTop = 1e9;
  if(r.error){ document.getElementById('ports-err').textContent = r.error; }
  if(!r.running){
    clearInterval(portsTimer);
    document.getElementById('ports-go').disabled = false;
    const box = document.getElementById('ports-out');
    if(!r.results.length){ box.innerHTML = '<div class="empty">Открытых портов не найдено</div>'; return; }
    box.innerHTML = r.results.map(h =>
      `<div class="host"><h3>${h.ip}<span class="name">${h.host||''}</span></h3>` +
      h.ports.map(p => `<span class="pill">${p.port}${p.service ? ' · '+p.service : ''}</span>`).join('') + '</div>').join('');
  }
}

/* ---------- LAN ---------- */
async function lanInit(){
  const r = await (await fetch('/api/mynet')).json();
  document.getElementById('lan-cidr').value = r.cidr;
}
let lanTimer = null;
async function lanStart(){
  const cidr = document.getElementById('lan-cidr').value.trim();
  document.getElementById('lan-err').textContent = '';
  const r = await fetch('/api/lan/scan', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({cidr})});
  const j = await r.json();
  if(j.error){ document.getElementById('lan-err').textContent = j.error; return; }
  document.getElementById('lan-go').disabled = true;
  document.getElementById('lan-bar').style.display = 'block';
  lanTimer = setInterval(lanPoll, 500);
}
async function lanPoll(){
  const r = await (await fetch('/api/lan/status')).json();
  document.getElementById('lan-barfill').style.width = r.progress + '%';
  document.getElementById('lan-log').textContent = r.log.join('\n');
  document.getElementById('lan-log').scrollTop = 1e9;
  if(r.error){ document.getElementById('lan-err').textContent = r.error; }
  if(!r.running){
    clearInterval(lanTimer);
    document.getElementById('lan-go').disabled = false;
    const box = document.getElementById('lan-out');
    if(!r.devices.length){ box.innerHTML = '<div class="empty">Устройств не найдено</div>'; return; }
    box.innerHTML = '<table><tr><th>IP</th><th>Имя</th><th>MAC</th><th>Производитель</th><th>Пинг</th></tr>' +
      r.devices.map(d => `<tr><td class="good">${d.ip}</td><td>${d.host||'—'}</td><td>${d.mac||'—'}</td>` +
        `<td class="mid">${d.vendor||''}</td><td>${d.ms} мс</td></tr>`).join('') + '</table>';
  }
}

/* ---------- WIFI ---------- */
async function wifiScan(){
  document.getElementById('wifi-err').textContent = '';
  const r = await (await fetch('/api/wifi/scan')).json();
  if(r.error){ document.getElementById('wifi-err').textContent = r.error; document.getElementById('wifi-out').innerHTML=''; return; }
  let h = '';
  if(r.channels && Object.keys(r.channels).length){
    const max = Math.max(...Object.values(r.channels));
    h += '<label>Загруженность каналов 2.4 ГГц (число сетей)</label><div class="chanbar">' +
      Object.entries(r.channels).sort((a,b)=>a[0]-b[0]).map(([ch,n]) =>
        `<div class="col"><div class="colbar" style="height:${Math.round(n/max*100)}%"></div><div class="lab">${ch}</div></div>`).join('') + '</div>';
  }
  h += '<table><tr><th>SSID</th><th>BSSID</th><th>Сигнал</th><th>Канал</th></tr>';
  for(const n of r.networks){
    for(const b of n.bssids){
      const sig = b.signal === null ? '—' : b.signal + '%';
      const cls = b.signal === null ? '' : (b.signal >= 60 ? 'good' : (b.signal >= 35 ? 'mid' : 'bad'));
      h += `<tr><td>${n.ssid}</td><td>${b.mac}</td><td class="sig ${cls}">${sig}</td><td>${b.channel??'—'}</td></tr>`;
    }
  }
  document.getElementById('wifi-out').innerHTML = h + '</table>';
}

/* ---------- QUALITY ---------- */
let qTimer = null;
async function qualityStart(){
  const host = document.getElementById('quality-host').value.trim() || '1.1.1.1';
  const r = await fetch('/api/quality/start', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({host})});
  const j = await r.json();
  if(j.error){ document.getElementById('quality-err').textContent = j.error; return; }
  document.getElementById('quality-err').textContent = '';
  clearInterval(qTimer); qTimer = setInterval(qualityPoll, 1000); qualityPoll();
}
async function qualityStop(){
  await fetch('/api/quality/stop', {method:'POST'});
  clearInterval(qTimer); qTimer = null; qualityPoll();
}
async function qualityPoll(){
  const r = await (await fetch('/api/quality/status')).json();
  const pts = r.points || [];
  const got = pts.filter(x => x !== null);
  const loss = pts.length ? Math.round((pts.length - got.length) * 100 / pts.length) : 0;
  let avg = 0, jit = 0, mn = 0, mx = 0;
  if(got.length){
    avg = Math.round(got.reduce((a,b)=>a+b,0)/got.length);
    mn = Math.min(...got); mx = Math.max(...got);
    if(got.length > 1){ let s = 0; for(let i=1;i<got.length;i++) s += Math.abs(got[i]-got[i-1]); jit = Math.round(s/(got.length-1)); }
  }
  const verdict = pts.length < 4 ? 'собираю данные…' :
    (loss === 0 && jit < 5 ? 'отлично для игр и звонков' : (loss < 5 && jit < 30 ? 'нормально для работы' : 'плохо — возможны лаги'));
  document.getElementById('quality-stats').innerHTML = pts.length ?
    '<table><tr><th>Пакетов</th><th>Потери</th><th>Мин</th><th>Ср</th><th>Макс</th><th>Джиттер</th><th>Оценка</th></tr>' +
    `<tr><td>${pts.length}</td><td class="${loss?'bad':'good'}">${loss}%</td><td>${mn} мс</td><td>${avg} мс</td>` +
    `<td>${mx} мс</td><td>${jit} мс</td><td>${verdict}</td></tr></table>` : '';
  const cv = document.getElementById('quality-chart');
  const ctx = cv.getContext('2d');
  ctx.clearRect(0, 0, cv.width, cv.height);
  if(got.length > 1){
    const maxv = Math.max(...got, 10) * 1.2;
    const step = cv.width / Math.max(pts.length - 1, 1);
    ctx.strokeStyle = '#388bfd'; ctx.lineWidth = 2; ctx.beginPath();
    let started = false;
    pts.forEach((v, i) => {
      if(v === null){ started = false; return; }
      const x = i * step, y = cv.height - (v / maxv) * (cv.height - 20) - 10;
      if(!started){ ctx.moveTo(x, y); started = true; } else { ctx.lineTo(x, y); }
    });
    ctx.stroke();
    ctx.fillStyle = '#f85149';
    pts.forEach((v, i) => { if(v === null){ ctx.fillRect(i * step - 1, cv.height - 12, 3, 12); } });
  }
  if(!r.running && qTimer){ clearInterval(qTimer); qTimer = null; }
}

/* ---------- SPEED ---------- */
let spTimer = null;
async function speedStart(){
  const mb = parseInt(document.getElementById('speed-mb').value) || 25;
  const r = await fetch('/api/speed/start', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({mb})});
  const j = await r.json();
  if(j.error){ document.getElementById('speed-err').textContent = j.error; return; }
  document.getElementById('speed-err').textContent = '';
  document.getElementById('speed-out').innerHTML = '';
  document.getElementById('speed-go').disabled = true;
  clearInterval(spTimer); spTimer = setInterval(speedPoll, 500); speedPoll();
}
async function speedPoll(){
  const r = await (await fetch('/api/speed/status')).json();
  const pct = r.total ? Math.min(100, Math.round(r.got * 100 / r.total)) : 0;
  document.getElementById('speed-barfill').style.width = pct + '%';
  if(r.got > 0 || r.done){
    document.getElementById('speed-out').innerHTML =
      '<table><tr><th>Скачано</th><th>Время</th><th>Скорость</th></tr><tr>' +
      `<td>${(r.got/1048576).toFixed(1)} / ${(r.total/1048576).toFixed(0)} МБ</td><td>${r.elapsed} с</td>` +
      `<td class="good" style="font-size:18px;font-weight:700">${r.mbps} Мбит/с</td></tr></table>` +
      (r.done && !r.error ? `<div class="pill">Итог: ${r.mbps} Мбит/с (download${r.mirror ? ' · ' + r.mirror : ''})</div>` : '') +
      (r.error ? `<div class="err">${r.error}</div>` : '');
  }
  if(r.done){ clearInterval(spTimer); spTimer = null; document.getElementById('speed-go').disabled = false; }
}

/* ---------- SSL ---------- */
async function sslCheck(){
  const host = document.getElementById('ssl-host').value.trim();
  const port = parseInt(document.getElementById('ssl-port').value) || 443;
  document.getElementById('ssl-err').textContent = '';
  document.getElementById('ssl-out').innerHTML = '<div class="empty">Проверяю…</div>';
  const r = await (await fetch(`/api/ssl?host=${encodeURIComponent(host)}&port=${port}`)).json();
  if(r.error){ document.getElementById('ssl-err').textContent = r.error; document.getElementById('ssl-out').innerHTML = ''; return; }
  const dcls = r.days === null ? '' : (r.days <= 0 ? 'bad' : (r.days <= 30 ? 'mid' : 'good'));
  document.getElementById('ssl-out').innerHTML =
    '<table><tr><th>Поле</th><th>Значение</th></tr>' +
    `<tr><td>Субъект</td><td>${r.subject}</td></tr>` +
    `<tr><td>Издатель</td><td>${r.issuer} (${r.issuer_cn})</td></tr>` +
    `<tr><td>Действует до</td><td class="${dcls}">${r.not_after}${r.days !== null ? ' (' + r.days + ' дн.)' : ''}</td></tr>` +
    `<tr><td>TLS</td><td>${r.tls} · ${r.cipher}</td></tr></table>` +
    (r.sans && r.sans.length ? '<label style="margin-top:12px">SAN</label><div>' + r.sans.map(s => `<span class="pill">${s}</span>`).join('') + '</div>' : '') +
    (r.days !== null && r.days <= 30 ? `<div class="err">⚠ Сертификат истекает через ${r.days} дн.!</div>` : '');
}

/* ---------- IPINFO / WHOIS ---------- */
async function ipInfo(){
  const q = document.getElementById('ipinfo-q').value.trim();
  document.getElementById('ipinfo-err').textContent = '';
  document.getElementById('ipinfo-out').innerHTML = '<div class="empty">Запрашиваю…</div>';
  const r = await (await fetch(`/api/ipinfo?ip=${encodeURIComponent(q)}`)).json();
  if(r.error){ document.getElementById('ipinfo-err').textContent = r.error; document.getElementById('ipinfo-out').innerHTML = ''; return; }
  const fields = [['ip','IP'],['hostname','Хостнейм'],['org','Провайдер'],['city','Город'],
                  ['region','Регион'],['country','Страна'],['loc','Координаты'],['timezone','Часовой пояс']];
  document.getElementById('ipinfo-out').innerHTML = '<table><tr><th>Поле</th><th>Значение</th></tr>' +
    fields.filter(([k]) => r[k]).map(([k, label]) => `<tr><td>${label}</td><td>${r[k]}</td></tr>`).join('') + '</table>';
}
async function whoisLookup(){
  const q = document.getElementById('ipinfo-q').value.trim();
  if(!q){ document.getElementById('ipinfo-err').textContent = 'Введите домен или IP'; return; }
  document.getElementById('ipinfo-err').textContent = '';
  document.getElementById('ipinfo-out').innerHTML = '<div class="empty">Запрашиваю WHOIS…</div>';
  const r = await (await fetch(`/api/whois?q=${encodeURIComponent(q)}`)).json();
  if(r.error){ document.getElementById('ipinfo-err').textContent = r.error; document.getElementById('ipinfo-out').innerHTML = ''; return; }
  document.getElementById('ipinfo-out').innerHTML =
    `<div class="log" style="max-height:300px">${r.text.replace(/</g,'&lt;')}</div>`;
}

/* ---------- WOL ---------- */
async function wolList(){
  const r = await (await fetch('/api/wol/list')).json();
  const box = document.getElementById('wol-out');
  if(!r.devices.length){ box.innerHTML = '<div class="empty">Список пуст — добавьте первое устройство</div>'; return; }
  box.innerHTML = '<table><tr><th>Имя</th><th>MAC</th><th>Статус</th><th></th></tr>' + r.devices.map(d =>
    `<tr class="devrow"><td>${d.name}</td><td>${d.mac}</td><td id="wol-st-${d.mac.replace(/[^0-9A-Fa-f]/g,'')}" class="offline">—</td>` +
    `<td><button onclick="wolWake('${d.mac}')">Разбудить</button>` +
    `<button onclick="wolCheck('${d.mac}')">Пинг</button>` +
    `<button onclick="wolRemove('${d.mac}')">Удалить</button></td></tr>`).join('') + '</table>';
}
async function wolAdd(){
  const name = document.getElementById('wol-name').value.trim();
  const mac = document.getElementById('wol-mac').value.trim();
  const r = await (await fetch('/api/wol/add', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name, mac})})).json();
  document.getElementById('wol-err').textContent = r.error || '';
  if(!r.error){ document.getElementById('wol-name').value=''; document.getElementById('wol-mac').value=''; wolList(); }
}
async function wolRemove(mac){
  await fetch('/api/wol/remove', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mac})});
  wolList();
}
async function wolWake(mac){
  const r = await (await fetch('/api/wol/wake', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mac})})).json();
  document.getElementById('wol-err').textContent = r.error || `Пакет отправлен (${r.bytes} байт)`;
}
async function wolCheck(mac){
  const r = await (await fetch('/api/wol/check', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mac})})).json();
  const id = 'wol-st-' + mac.replace(/[^0-9A-Fa-f]/g,'');
  const el = document.getElementById(id);
  if(el){ el.textContent = r.alive ? `в сети (${r.ms} мс)` : 'не отвечает'; el.className = r.alive ? 'online' : 'offline'; }
}
async function wolCheckAll(){
  const r = await (await fetch('/api/wol/list')).json();
  for(const d of r.devices){ wolCheck(d.mac); }
}
</script></body></html>"""


# ================= HTTP =================

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, data, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj):
        self._send(json.dumps(obj, ensure_ascii=False))

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        raw = self.rfile.read(n).decode("utf-8")
        try:
            return json.loads(raw)
        except ValueError:
            return raw  # DNS-apply шлёт просто строку

    def do_GET(self):
        global last_heartbeat
        path = self.path.split("?")[0]
        if path == "/":
            last_heartbeat = time.time()
            self._send(HTML.replace("%PRESETS%", json.dumps(PORT_PRESETS)), "text/html; charset=utf-8")
        elif path == "/api/heartbeat":
            last_heartbeat = time.time()
            self._json({"ok": True})
        elif path == "/api/mynet":
            self._json({"cidr": my_network()})
        elif path == "/api/dns/status":
            self._json(dns_job)
        elif path == "/api/ports/status":
            self._json(ports_job)
        elif path == "/api/ports/csv":
            self._send(ports_csv(), "text/csv; charset=utf-8",
                       [("Content-Disposition", 'attachment; filename="scan.csv"')])
        elif path == "/api/lan/status":
            self._json(lan_job)
        elif path == "/api/quality/status":
            self._json(quality_job)
        elif path == "/api/speed/status":
            self._json(speed_job)
        elif path == "/api/ssl":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            host = qs.get("host", [""])[0].strip()
            try:
                port = max(1, min(int(qs.get("port", ["443"])[0] or 443), 65535))
            except ValueError:
                port = 443
            if not host:
                self._json({"error": "Укажите хост"})
            else:
                data, err = ssl_lookup(host, port)
                self._json({"error": err} if err else data)
        elif path == "/api/ipinfo":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            data, err = ipinfo_lookup(qs.get("ip", [""])[0].strip())
            self._json({"error": err} if err else data)
        elif path == "/api/whois":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            q = qs.get("q", [""])[0].strip()
            if not q:
                self._json({"error": "Введите домен или IP"})
            else:
                data, err = whois_lookup(q)
                self._json({"error": err} if err else data)
        elif path == "/api/wifi/scan":
            data, err = wifi_scan()
            if err:
                self._json({"error": err})
            else:
                self._json(data)
        elif path == "/api/wol/list":
            self._json({"devices": wol_load()})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = self.path.split("?")[0]
        req = self._body()

        if path == "/api/dns/start":
            if dns_job["running"]:
                self._json({"error": "Тест уже идёт"})
                return
            threading.Thread(target=dns_run, daemon=True).start()
            self._json({"ok": True})

        elif path == "/api/dns/apply":
            name = req if isinstance(req, str) else ""
            ok, message = dns_apply(name)
            self._json({"ok": ok, "message": message})

        elif path == "/api/ports/scan":
            if ports_job["running"]:
                self._json({"error": "Сканирование уже идёт"})
                return
            try:
                ports = parse_ports(req.get("ports", ""))
            except ValueError as exc:
                self._json({"error": str(exc)})
                return
            target = req.get("target", "").strip()
            if not target:
                self._json({"error": "Укажите цель"})
                return
            threading.Thread(target=ports_run, args=(target, ports), daemon=True).start()
            self._json({"ok": True})

        elif path == "/api/lan/scan":
            if lan_job["running"]:
                self._json({"error": "Сканирование уже идёт"})
                return
            cidr = req.get("cidr", "").strip() or my_network()
            threading.Thread(target=lan_run, args=(cidr,), daemon=True).start()
            self._json({"ok": True})

        elif path == "/api/quality/start":
            if quality_job["running"]:
                self._json({"error": "Замер уже идёт"})
                return
            host = req.get("host", "").strip() or "1.1.1.1"
            quality_job["host"] = host
            quality_job["running"] = True
            threading.Thread(target=quality_loop, args=(host,), daemon=True).start()
            self._json({"ok": True})

        elif path == "/api/quality/stop":
            quality_job["running"] = False
            self._json({"ok": True})

        elif path == "/api/speed/start":
            if speed_job["running"]:
                self._json({"error": "Замер уже идёт"})
                return
            try:
                mb = max(5, min(int(req.get("mb", 25)), 200))
            except (TypeError, ValueError):
                mb = 25
            threading.Thread(target=speed_run, args=(mb,), daemon=True).start()
            self._json({"ok": True})

        elif path == "/api/wol/add":
            name = req.get("name", "").strip()
            mac = req.get("mac", "").strip()
            if not name:
                self._json({"error": "Введите имя"})
                return
            if not wol_valid_mac(mac):
                self._json({"error": "Некорректный MAC-адрес"})
                return
            devices = wol_load()
            mac_norm = mac.upper().replace("-", ":")
            devices = [d for d in devices if d["mac"].upper() != mac_norm]
            devices.append({"name": name, "mac": mac_norm})
            wol_save(devices)
            self._json({"ok": True})

        elif path == "/api/wol/remove":
            mac = req.get("mac", "").upper()
            wol_save([d for d in wol_load() if d["mac"].upper() != mac])
            self._json({"ok": True})

        elif path == "/api/wol/wake":
            mac = req.get("mac", "")
            if not wol_valid_mac(mac):
                self._json({"error": "Некорректный MAC"})
                return
            sent = wol_wake(mac)
            self._json({"ok": True, "bytes": sent})

        elif path == "/api/wol/check":
            mac = req.get("mac", "")
            device = next((d for d in wol_load() if d["mac"].upper() == mac.upper()), None)
            ip = None
            if device:
                # ищем IP по ARP-таблице
                mac_clean = device["mac"].replace(":", "").upper()
                for ip_addr, mac_addr in arp_table().items():
                    if mac_addr == mac_clean:
                        ip = ip_addr
                        break
            if not ip:
                self._json({"alive": False})
                return
            ms = ping_once(ip)
            self._json({"alive": ms is not None, "ms": ms})

        else:
            self.send_response(404)
            self.end_headers()


def main():
    hide_console()
    server = None
    port = PORT
    for cand in range(PORT, PORT + 5):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", cand), Handler)
            port = cand
            break
        except OSError:
            continue
    if server is None:
        raise SystemExit(f"Порты {PORT}-{PORT + 4} заняты - закройте лишние копии")
    webbrowser.open(f"http://localhost:{port}")

    def watchdog():
        while True:
            time.sleep(3)
            if time.time() - last_heartbeat > HEARTBEAT_TIMEOUT_SEC:
                os._exit(0)

    threading.Thread(target=watchdog, daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
