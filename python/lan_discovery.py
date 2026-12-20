# -*- coding: utf-8 -*-
"""
LAN Discovery — обнаружение устройств в локальной сети.
Пингует подсеть параллельно, собирает IP, имя, MAC и производителя.
Веб-интерфейс: http://localhost:5011
Закрыли вкладку браузера — утилита выключается сама (heartbeat, ~15 сек).
"""
import ctypes
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 5011
HEARTBEAT_TIMEOUT_SEC = 15
last_heartbeat = time.time()

# мини-база OUI (первые 3 байта MAC -> производитель)
OUI = {
    "001A2B": "Cisco", "3C5A37": "Cisco", "F80F41": "Cisco",
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "18C086": "TP-Link", "50C7BF": "TP-Link", "C025E9": "TP-Link",
    "1C5F2B": "D-Link", "785476": "D-Link",
    "00E04C": "Realtek", "525400": "QEMU/KVM",
    "080027": "VirtualBox", "005056": "VMware", "000C29": "VMware",
    "00155D": "Microsoft Hyper-V", "00163E": "Xen",
    "F4F5D8": "Google", "A47733": "Google",
    "3C22FB": "Apple", "A4B197": "Apple", "F0B479": "Apple",
    "AC87A3": "Samsung", "E8508B": "Samsung", "4889E7": "Samsung",
    "F81A67": "Xiaomi", "58B035": "Xiaomi",
    "04D38A": "Huawei", "AC853D": "Huawei",
    "94E70B": "MikroTik", "4C5E0C": "MikroTik", "74DAC1": "MikroTik",
    "DC9FDB": "Ubiquiti", "788A20": "Ubiquiti", "E063DA": "Ubiquiti",
}

state = {"running": False, "progress": 0, "total": 0, "done": 0,
         "devices": [], "log": [], "error": ""}


def hide_console():
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.user32.ShowWindow(ctypes.windll.kernel32.GetConsoleWindow(), 0)
        except Exception:
            pass


def run_cmd(args):
    r = subprocess.run(args, capture_output=True, text=True, encoding="cp866",
                       errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return r.stdout + r.stderr


def log(msg):
    state["log"].append(msg)
    state["log"] = state["log"][-300:]


def my_network():
    """Определяем свою подсеть /24 по основному интерфейсу."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"


def ping(ip):
    out = run_cmd(["ping", "-n", "1", "-w", "400", ip])
    m = re.search(r"(?:время|time)[=<]\s*(\d+)\s*(?:мс|ms)", out, re.IGNORECASE)
    if m:
        return int(m.group(1))
    return None


def arp_table():
    """IP -> MAC из таблицы ARP."""
    out = run_cmd(["arp", "-a"])
    table = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F-:]+)", out):
        mac = m.group(2).replace("-", "").upper()
        table[m.group(1)] = mac
    return table


def vendor_of(mac):
    return OUI.get(mac[:6], "")


def run_scan(cidr):
    state.update(running=True, devices=[], log=[], error="", done=0, progress=0)
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = [str(ip) for ip in net.hosts()]
        if len(hosts) > 1024:
            raise ValueError("Слишком большая подсеть (максимум /22)")
    except ValueError as exc:
        state["error"] = f"Некорректная подсеть: {exc}"
        state["running"] = False
        return

    state["total"] = len(hosts)
    log(f"Сканирую {cidr} — {len(hosts)} адресов...")

    alive = []
    with ThreadPoolExecutor(max_workers=100) as pool:
        futures = {pool.submit(ping, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            state["done"] += 1
            state["progress"] = round(state["done"] * 100 / state["total"])
            ms = fut.result()
            if ms is not None:
                alive.append((ip, ms))

    log(f"Откликнулось устройств: {len(alive)}. Читаю ARP-таблицу и имена...")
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
        devices.append({
            "ip": ip, "host": names.get(ip, ""), "mac": mac,
            "vendor": vendor_of(mac) if mac else "",
            "ms": ms,
        })
    state["devices"] = devices
    log(f"Готово: найдено {len(devices)} устройств")
    state["running"] = False


HTML = r"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>LAN Discovery</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; font-family:'Segoe UI',system-ui,sans-serif; }
  body { min-height:100vh; background: radial-gradient(1200px 600px at 20% 10%, #1b2a4a 0%, #0d1117 55%); color:#e6edf3; padding:24px; display:flex; justify-content:center; }
  .wrap { width:100%; max-width:820px; }
  .card { background:rgba(22,27,34,.92); border:1px solid #30363d; border-radius:16px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,.5); backdrop-filter:blur(8px); margin-bottom:16px; }
  h1 { font-size:22px; color:#79c0ff; margin-bottom:4px; }
  .sub { color:#8b949e; font-size:13px; margin-bottom:20px; }
  label { font-size:12px; color:#8b949e; text-transform:uppercase; letter-spacing:.5px; display:block; margin-bottom:6px; }
  input[type=text] { width:100%; padding:10px 12px; background:#0d1117; border:1px solid #30363d; border-radius:8px; color:#e6edf3; font-size:14px; font-family:Consolas,monospace; margin-bottom:14px; }
  input[type=text]:focus { outline:none; border-color:#388bfd; }
  .actions { display:flex; gap:10px; }
  button { flex:1; padding:12px; border:none; border-radius:10px; font-size:15px; font-weight:600; cursor:pointer; transition:.15s; color:#fff; }
  .btn-go { background:linear-gradient(135deg,#1f6feb,#388bfd); }
  .btn-go:hover { background:linear-gradient(135deg,#388bfd,#58a6ff); }
  .btn-go:disabled { opacity:.5; cursor:not-allowed; }
  .bar { height:6px; background:#21262d; border-radius:3px; overflow:hidden; margin-bottom:12px; display:none; }
  .bar > div { height:100%; background:linear-gradient(90deg,#1f6feb,#58a6ff); width:0%; transition:width .2s; }
  .log { background:#010409; border:1px solid #30363d; border-radius:8px; padding:12px; font-family:Consolas,monospace; font-size:12px; color:#7ee787; max-height:120px; overflow:auto; white-space:pre-wrap; }
  table { width:100%; border-collapse:collapse; font-size:13.5px; }
  th { text-align:left; color:#8b949e; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.5px; padding:8px 6px; border-bottom:1px solid #30363d; }
  td { padding:8px 6px; border-bottom:1px solid #21262d; font-family:Consolas,monospace; }
  tr:hover td { background:rgba(31,111,235,.06); }
  .ok { color:#3fb950; }
  .vendor { color:#d29922; font-family:'Segoe UI',sans-serif; }
  .empty { color:#8b949e; font-size:14px; text-align:center; padding:20px; }
  .err { color:#f85149; font-size:14px; margin-top:10px; }
</style></head><body>
<div class="wrap">
<div class="card">
  <h1>LAN Discovery</h1>
  <div class="sub">Кто в сети: IP, имя, MAC, производитель, пинг · всё локально (127.0.0.1)</div>
  <label>Подсеть (CIDR)</label>
  <input type="text" id="cidr" value="">
  <div class="actions">
    <button class="btn-go" id="go" onclick="start()">Сканировать сеть</button>
  </div>
  <div class="err" id="err"></div>
</div>
<div class="card">
  <div class="bar" id="bar"><div id="barfill"></div></div>
  <div class="log" id="log">Готов к работе.&#10;</div>
</div>
<div class="card" id="results"><div class="empty">Устройства появятся здесь</div></div>
</div>
<script>
async function init(){
  const r = await (await fetch('/api/mynet')).json();
  document.getElementById('cidr').value = r.cidr;
}
let timer = null;
async function start(){
  const cidr = document.getElementById('cidr').value.trim();
  document.getElementById('err').textContent = '';
  const r = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({cidr})});
  const j = await r.json();
  if(j.error){ document.getElementById('err').textContent = j.error; return; }
  document.getElementById('go').disabled = true;
  document.getElementById('bar').style.display = 'block';
  timer = setInterval(poll, 500);
}
async function poll(){
  const r = await (await fetch('/api/status')).json();
  document.getElementById('barfill').style.width = r.progress + '%';
  document.getElementById('log').textContent = r.log.join('\n');
  document.getElementById('log').scrollTop = 1e9;
  if(r.error){ document.getElementById('err').textContent = r.error; }
  if(!r.running){
    clearInterval(timer);
    document.getElementById('go').disabled = false;
    render(r.devices);
  }
}
function render(devices){
  const box = document.getElementById('results');
  if(!devices.length){ box.innerHTML = '<div class="empty">Устройств не найдено</div>'; return; }
  box.innerHTML = '<table><tr><th>IP</th><th>Имя</th><th>MAC</th><th>Производитель</th><th>Пинг</th></tr>' +
    devices.map(d => `<tr><td class="ok">${d.ip}</td><td>${d.host||'—'}</td><td>${d.mac||'—'}</td>` +
      `<td class="vendor">${d.vendor||''}</td><td>${d.ms} мс</td></tr>`).join('') + '</table>';
}
init();
setInterval(()=>fetch('/api/heartbeat'), 3000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def do_GET(self):
        global last_heartbeat
        path = self.path.split("?")[0]
        if path == "/":
            last_heartbeat = time.time()
            data = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path == "/api/heartbeat":
            last_heartbeat = time.time()
            self._json({"ok": True})
        elif path == "/api/status":
            self._json(state)
        elif path == "/api/mynet":
            self._json({"cidr": my_network()})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/api/scan":
            if state["running"]:
                self._json({"error": "Сканирование уже идёт"})
                return
            req = self._body()
            cidr = req.get("cidr", "").strip() or my_network()
            threading.Thread(target=run_scan, args=(cidr,), daemon=True).start()
            self._json({"ok": True})
        else:
            self.send_response(404)
            self.end_headers()


def main():
    hide_console()
    webbrowser.open(f"http://localhost:{PORT}")

    def watchdog():
        while True:
            time.sleep(3)
            if time.time() - last_heartbeat > HEARTBEAT_TIMEOUT_SEC:
                os._exit(0)

    threading.Thread(target=watchdog, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
