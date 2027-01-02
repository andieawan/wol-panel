#!/usr/bin/env python3
"""
WOL Panel - panel web ringan untuk menghidupkan komputer lewat Wake-on-LAN.
Hanya memakai pustaka standar Python 3 (tanpa pip install).

Semua pengaturan (perangkat, pengguna, pengaturan umum) dikelola dari web,
menu "Pengaturan" (khusus peran admin).

Perintah terminal:
  python3 wol.py init              buat config.json + akun admin pertama
  python3 wol.py users             tampilkan daftar akun
  python3 wol.py resetpw <nama>    reset password / buat admin jika lupa password
  python3 wol.py list              tampilkan daftar komputer + status
  python3 wol.py wake <id>         kirim magic packet dari terminal
  python3 wol.py serve             jalankan panel web
"""
import base64
import fcntl
import fnmatch
import getpass
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import signal
import struct
import shutil
import socket
import subprocess
import sys
import termios
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("WOL_CONFIG", os.path.join(BASE, "config.json"))
LOG_PATH = os.environ.get("WOL_LOG", os.path.join(BASE, "wol.log"))
COOKIE = "wol_session"
CFG = {}
CFG_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
FAILS = {}  # ip -> [waktu] percobaan login gagal
FAIL_LIMIT, FAIL_WINDOW = 5, 600
WAKE_COOLDOWN = {}  # id perangkat -> waktu terakhir dikirim
WAKE_JOB = {}       # hidupkan serentak per kategori: {"running", "group", "ids", "done", "gap", "start", "by", "stop"}
WAKE_JOB_LOCK = threading.Lock()
AGENT_JOB = {}      # perbarui agen per kategori dari Beranda: {"running", "group", "n", "start"}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
USER_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
DEFAULT_REMOTE = "https://remotedesktop.google.com/access"
AGENT_TEMPLATE = os.path.join(BASE, "windows-agent.ps1")
AGENT_PORT = 8765
AGENT_TOKENS = {}  # token sekali-pakai untuk unduh pemasang agen -> (id perangkat, kedaluwarsa)
AGENT_TOKEN_TTL = 900
JOIN_TEMPLATE = os.path.join(BASE, "windows-join.ps1")
DEFAULT_GROUP = "Komputer pengguna"
GROUP_SUGGEST = ("Komputer pengguna", "Komputer lab", "Komputer kantor")
JOIN_TTL = 24 * 3600   # perintah "Tambah lewat skrip" berlaku 24 jam, boleh dipakai di banyak komputer
PENDING_MAX = 300
SHUTDOWN_DELAY = 10  # detik peringatan di layar sebelum komputer mati
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Notifikasi Telegram lewat Backup Master (Pengaturan → Umum). kunci => label
NOTIFY_EVENTS = {"down": "VM tidak terjangkau / kembali terjangkau", "health": "Aplikasi di VM bermasalah / pulih",
                 "security": "Ada update keamanan OS", "failed": "Update / reboot dari panel gagal"}


# ---------------------------------------------------------------- konfigurasi
def migrate(cfg):
    """Menyesuaikan config versi lama (password berupa string) ke format baru."""
    for u, v in list(cfg.get("users", {}).items()):
        if isinstance(v, str):
            cfg["users"][u] = {"hash": v, "role": "admin", "sv": 0}
    cfg.setdefault("devices", [])
    cfg.setdefault("trust_proxy", False)
    cfg.setdefault("session_hours", 12)
    cfg.setdefault("wake_gap", 10)
    cfg.setdefault("app_rules", [])
    cfg.setdefault("scan_minutes", 60)
    cfg.setdefault("vms", [])
    cfg.setdefault("vm_check_hours", 6)
    cfg.setdefault("pending", [])
    cfg.setdefault("health_minutes", 5)
    cfg.setdefault("bm_url", "")
    cfg.setdefault("bm_key", "")
    cfg.setdefault("notify", {k: True for k in NOTIFY_EVENTS})
    for d in cfg.get("devices", []) + cfg.get("pending", []):
        d.setdefault("kind", "lab" if "lab" in str(d.get("group", "")).lower() else "desktop")
    if cfg.get("join"):  # perintah daftar lama (satu untuk semua) -> per jenis
        j = cfg.pop("join")
        cfg.setdefault("joins", {})["lab" if "lab" in str(j.get("group", "")).lower() else "desktop"] = j
    cfg.setdefault("joins", {})
    for r in cfg.get("app_rules", []):  # aturan lama yang terlanjur menyimpan karakter rusak
        r["pattern"] = clean_text(r.get("pattern"))   # komputer yang mendaftar lewat skrip, menunggu ditambahkan admin
    return cfg


def load_config():
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return migrate(json.load(f))


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    if os.geteuid() == 0:  # dijalankan root (mis. resetpw): pertahankan pemilik agar layanan tetap bisa membaca
        try:
            st = os.stat(CONFIG_PATH if os.path.exists(CONFIG_PATH) else BASE)
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
    os.replace(tmp, CONFIG_PATH)


def hash_password(pw, iterations=200_000):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def check_password(pw, stored):
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


def normalize_mac(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(h) != 12:
        raise ValueError(f"MAC address tidak valid: {mac!r}")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper()


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")[:32] or "pc"


BAD_CHARS = re.compile(r"[\x00-\x1f\x7f\ufffd]")


def clean_text(text):
    """Buang karakter kontrol (mis. NUL di ujung nama aplikasi dari registry) dan karakter rusak (U+FFFD)."""
    return BAD_CHARS.sub("", str(text or "")).strip()


def clean_app(a):
    for k in ("name", "version", "publisher", "scope"):
        if isinstance(a.get(k), str):
            a[k] = clean_text(a[k])
    return a


def clean_group(text):
    g = re.sub(r"\s+", " ", str(text or "")).strip()[:40]
    return g or DEFAULT_GROUP


KINDS = {"desktop": "Komputer desktop", "lab": "Komputer lab"}
KIND_GROUP = {"desktop": "Komputer pengguna", "lab": "Komputer Lab"}
KIND_SUGGEST = {"desktop": ("Komputer pengguna", "Komputer kantor", "Komputer guru"), "lab": ("Komputer Lab", "Lab 1", "Lab 2")}
KIND_TAB = {"desktop": "komputer", "lab": "lab"}


def dev_kind(d):
    """'lab' atau 'desktop'. Data lama tanpa jenis: dari nama kategorinya."""
    k = d.get("kind")
    if k in KINDS:
        return k
    return "lab" if "lab" in clean_group(d.get("group")).lower() else "desktop"


def device_groups(kind=None):
    """Kategori komputer berurutan sesuai kemunculan pertama di daftar komputer."""
    out = []
    for d in CFG.get("devices", []):
        if kind and dev_kind(d) != kind:
            continue
        g = clean_group(d.get("group"))
        if g not in out:
            out.append(g)
    return out


def group_datalist(dl_id, kind=None):
    opts = list(dict.fromkeys(device_groups(kind) + list(KIND_SUGGEST.get(kind) or GROUP_SUGGEST)))
    return f'<datalist id="{dl_id}">' + "".join(f'<option value="{E(o)}">' for o in opts) + "</datalist>"


def name_key(d):
    """Urutan alami nama komputer: LAB1-PC2 sebelum LAB1-PC10."""
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", str(d.get("name") or d.get("host") or ""))]


def by_name(devs):
    return sorted(devs, key=name_key)


def keep_group_order(groups):
    """Urutan kategori tetap seperti urutan pertama kali muncul di daftar komputer (tidak ikut urutan nama)."""
    order = device_groups()
    return dict(sorted(groups.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else len(order)))


def can_access(user, dev):
    """Admin: semua komputer. Pengguna: komputer yang diizinkan admin (data lama tanpa daftar = semua)."""
    rec = CFG["users"].get(user) or {}
    if rec.get("role") == "admin":
        return True
    allowed = rec.get("devices", "*")
    return allowed == "*" or dev["id"] in allowed


def user_devices(user):
    return by_name(d for d in CFG.get("devices", []) if can_access(user, d))


def is_admin(user):
    return CFG["users"].get(user, {}).get("role") == "admin"


def admin_count():
    return sum(1 for u in CFG["users"].values() if u.get("role") == "admin")


# ------------------------------------------------------------- wake-on-lan
def parse_prefix(text):
    """'24', '/24', atau '255.255.254.0' -> 24. ValueError bila tidak valid."""
    t = (text or "").strip().lstrip("/")
    if not t:
        return 24
    if "." in t:
        n = ipaddress.IPv4Network(f"0.0.0.0/{t}").prefixlen
    else:
        n = int(t)
    if not 8 <= n <= 30:
        raise ValueError
    return n


def dev_network(dev):
    """Jaringan (subnet) komputer, mis. 192.168.20.0/23; None bila IP belum diisi."""
    if not dev.get("ip"):
        return None
    try:
        return ipaddress.IPv4Network(f"{dev['ip']}/{int(dev.get('prefix') or 24)}", strict=False)
    except ValueError:
        return None


def wol_relays(dev, targets):
    """Minta agen di komputer lain yang hidup di subnet yang sama untuk mengirim magic packet.
    Dipakai bila panel ada di subnet lain (router tidak meneruskan broadcast antar subnet)."""
    net = dev_network(dev)
    if not net:
        return []
    try:
        if ipaddress.IPv4Address(local_ip_for(dev["ip"])) in net:
            return []  # panel satu subnet: broadcast biasa sudah sampai
    except (OSError, ValueError):
        pass
    cands = [d for d in list(CFG.get("devices", [])) if d is not dev and d.get("agent_secret") and d.get("ip")
             and (d.get("agent_version") or 5) >= 5 and ipaddress.IPv4Address(d["ip"]) in net]
    if not cands:
        return []
    payload = {"action": "wol", "mac": normalize_mac(dev["mac"]), "targets": targets, "port": int(dev.get("port", 9))}

    def one(d):
        try:
            return d["name"] if agent_cmd(d, "panel", payload, timeout=3).get("ok") else None
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=min(8, len(cands))) as ex:
        return [n for n in ex.map(one, cands[:16]) if n]


def magic_packet(mac):
    return b"\xff" * 6 + bytes.fromhex(normalize_mac(mac).replace(":", "")) * 16


def send_wol(dev):
    pkt = magic_packet(dev["mac"])
    # kirim ke broadcast subnet DAN broadcast umum: jika netmask server berbeda,
    # broadcast subnet bisa dianggap alamat biasa dan paket tidak pernah keluar
    targets = []
    net = dev_network(dev)
    for t in (dev.get("broadcast"), str(net.broadcast_address) if net else None, "255.255.255.255"):
        if t and t not in targets:
            targets.append(t)
    ports = [int(dev.get("port", 9))]
    if ports[0] == 9:
        ports.append(7)  # sebagian kartu jaringan hanya mendengar port 7
    sent, errors = 0, []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(3):
            for t in targets:
                for p in ports:
                    try:
                        s.sendto(pkt, (t, p))
                        sent += 1
                    except OSError as e:
                        errors.append(f"{t}: {e.strerror or e}")
            time.sleep(0.1)
    relays = wol_relays(dev, targets)
    if not sent and not relays:
        raise OSError("; ".join(sorted(set(errors))))
    return {"targets": targets, "relays": relays}


MAC_RE = re.compile(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")


def check_port(ip, port):
    try:
        socket.create_connection((ip, int(port)), timeout=0.8).close()
        return True
    except OSError:
        return False


def check_arp(ip):
    """Kirim ARP request (hanya untuk satu jaringan/subnet yang sama).
    Windows tetap menjawab ARP walau ping diblokir firewall.
    Hasil: (True/False/None, mac_yang_menjawab). None = arping tidak tersedia/gagal jalan."""
    exe = shutil.which("arping")
    if not exe:
        return None, None
    try:
        r = subprocess.run([exe, "-c", "1", "-w", "1", ip], capture_output=True, text=True, timeout=4)
    except Exception:
        return None, None
    m = MAC_RE.search(r.stdout)
    if m:
        return True, normalize_mac(m.group(1))
    if "Operation not permitted" in r.stderr or "permission" in r.stderr.lower():
        return None, None
    return False, None


def check_ping(ip):
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            return True
        if "not permitted" in r.stderr or "permission" in r.stderr.lower():
            return None
        return False
    except Exception:
        return None


def same_subnet(dev):
    """True bila panel satu subnet dengan komputer (ARP hanya bekerja di subnet yang sama)."""
    net = dev_network(dev)
    try:
        return bool(net) and ipaddress.IPv4Address(local_ip_for(dev["ip"])) in net
    except (OSError, ValueError):
        return True


def is_online(dev):
    ip = dev.get("ip")
    if not ip:
        return None
    ports = list(dev.get("check_ports", []))
    if dev.get("agent_secret"):  # port agen hanya dibuka untuk IP panel: tembus antar subnet
        ports.append(int(dev.get("agent_port", AGENT_PORT)))
    if any(check_port(ip, p) for p in ports):
        return True
    if same_subnet(dev):
        arp, _ = check_arp(ip)
        if arp:
            return True
    return bool(check_ping(ip))


def diagnose(dev):
    ip = dev.get("ip")
    if not ip:
        return "IP komputer belum diisi, status tidak bisa dicek."
    out = []
    for p in dev.get("check_ports", []):
        out.append(f"Port {p}: {'terbuka' if check_port(ip, p) else 'tertutup'}")
    arp, mac = check_arp(ip) if same_subnet(dev) else ("beda", None)
    if arp == "beda":
        out.append(f"Cek ARP: dilewati, ARP tidak bisa menembus router (beda subnet dengan panel); status dicek lewat agen"
                   f"{', port cek' if dev.get('check_ports') else ''} dan ping")
    elif arp is None:
        out.append("ARP: arping belum terpasang / tidak diizinkan (jalankan ulang install.sh)")
    elif arp:
        cocok = mac == normalize_mac(dev["mac"])
        out.append(f"ARP: dijawab oleh {mac} ({'MAC cocok' if cocok else 'MAC TIDAK cocok — cek IP/MAC yang diisi'})")
    else:
        out.append("ARP: tidak ada jawaban (komputer mati, IP salah, atau beda jaringan)")
    net = dev_network(dev)
    wol_to = [t for t in dict.fromkeys([dev.get("broadcast"), str(net.broadcast_address) if net else None, "255.255.255.255"]) if t]
    sub_bc = str(net.broadcast_address) if net else None
    out.append("WOL dikirim ke: " + ", ".join(t + (" (lewat router)" if t == dev.get("broadcast") and t != sub_bc else "") for t in wol_to)
               + ("" if same_subnet(dev) or (dev.get("broadcast") and dev.get("broadcast") != sub_bc)
                  else " — beda subnet: isi Alamat WOL tambahan dengan IP ARP-broadcast di router"))
    pg = check_ping(ip)
    out.append("Ping: " + {True: "menjawab", False: "tidak menjawab (wajar jika diblokir Windows Firewall)",
                            None: "tidak diizinkan di server (jalankan ulang install.sh)"}[pg])
    if dev.get("agent_secret"):
        ok, why = agent_ping(dev)
        if ok:
            v, t = agent_info(dev), template_version()
            if v:
                set_agent_version(dev, v)
            state = ("terbaru" if v == t else "perlu pasang ulang sekali" if v < MIN_UPDATABLE else f"versi {t} tersedia — klik Perbarui agen") if v else ""
            if v:
                out.append(f"Agen: aktif, versi {v}" + (f" ({state})" if state else ""))
            else:
                why = agent_info_why(dev)
                hint = (" Kemungkinan proses agen lama masih berjalan: restart komputer itu, atau jalankan ulang skrip daftar."
                        if "kunci" in why else "")
                out.append(f"Agen: menjawab, tapi perintah panel ditolak — {why or 'jawaban tidak dikenal'}.{hint}")
        else:
            out.append("Agen: " + why)
    return f"Tes {dev['name']} ({ip}) — " + " · ".join(out)


# ------------------------------------------------------- agen Windows
def local_ip_for(target):
    """IP server ini yang dipakai untuk menjangkau target (dipakai agen sebagai IP panel yang diizinkan)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((target, 9))
        return s.getsockname()[0]


def agent_url(dev, path):
    return f"http://{dev['ip']}:{int(dev.get('agent_port', AGENT_PORT))}{path}"


def agent_error(e):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 403:
            return "agen menolak IP panel (IP panel berubah?) — pasang ulang agen"
        if e.code == 401:
            body = e.read().decode("utf-8", "replace").strip()
            if body == "clock":
                return "jam panel dan komputer selisih lebih dari 2 menit — samakan jamnya"
            return "kunci agen tidak cocok — pasang ulang agen"
        return f"agen menjawab error {e.code}"
    return "agen tidak merespons (komputer mati, atau agen belum terpasang)"


def agent_ping(dev):
    try:
        with NO_PROXY.open(agent_url(dev, "/ping"), timeout=2) as r:
            return r.read().strip() == b"ok", "jawaban tidak dikenal"
    except Exception as e:
        return False, agent_error(e)


def agent_shutdown(dev, user, delay=SHUTDOWN_DELAY):
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    by = re.sub(r"[^A-Za-z0-9._-]", "", user)[:32]
    msg = f"shutdown|{ts}|{nonce}|{delay}|{by}"
    sig = hmac.new(dev["agent_secret"].encode(), msg.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(agent_url(dev, "/shutdown"), data=b"", method="POST", headers={
        "X-WOL-Time": ts, "X-WOL-Nonce": nonce, "X-WOL-Delay": str(delay), "X-WOL-User": by, "X-WOL-Signature": sig})
    with NO_PROXY.open(req, timeout=5) as r:
        return r.read().strip() == b"ok"


class AgentOld(Exception):
    pass


def agent_cmd(dev, user, payload, timeout=60):
    """Perintah JSON bertanda tangan ke agen (pindai / uninstall). Agen v1 menjawab 404 -> AgentOld."""
    body = json.dumps(payload, separators=(",", ":"))
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    by = re.sub(r"[^A-Za-z0-9._-]", "", user)[:32]
    sig = hmac.new(dev["agent_secret"].encode(), f"cmd|{ts}|{nonce}|{hashlib.sha256(body.encode()).hexdigest()}|{by}".encode(),
                   hashlib.sha256).hexdigest()
    req = urllib.request.Request(agent_url(dev, "/cmd"), data=body.encode(), method="POST", headers={
        "Content-Type": "application/json", "X-WOL-Time": ts, "X-WOL-Nonce": nonce, "X-WOL-User": by, "X-WOL-Signature": sig})
    try:
        with NO_PROXY.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8-sig"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise AgentOld() from e
        raise


# ------------------------------------------------------- pemindai aplikasi
SCAN_PATH = os.environ.get("WOL_SCAN", os.path.join(BASE, "scan.json"))
SCANS = {}            # id perangkat -> {"time", "apps", "error", "auto": [catatan hapus otomatis]}
SCAN_LOCK = threading.Lock()
SCAN_BUSY = set()     # perangkat yang sedang dipindai / di-uninstall
AUTO_FAIL = {}        # (perangkat, id aplikasi) -> waktu gagal hapus otomatis terakhir
AUTO_RETRY = 6 * 3600
# tidak pernah dihapus otomatis walau cocok aturan (tetap bisa di-uninstall manual)
PROTECTED = re.compile(r"wol panel|visual c\+\+|\.net|windows|driver|intel|nvidia|realtek|webview|microsoft edge|"
                       r"microsoft office|microsoft 365|update health|chrome remote desktop", re.I)


SOURCES = (("luar", "Dari luar"), ("store", "Store"), ("bawaan", "Bawaan"))
SYSTEM_NAME = re.compile(r"visual c\+\+|\.net|windows|driver|webview|microsoft edge|onedrive|update health|"
                         r"runtime|redistributable|directx|vcredist|chipset|bluetooth|audio|graphics", re.I)
OEM_PUBLISHER = re.compile(r"^(microsoft|intel|realtek|nvidia|amd|advanced micro devices|synaptics|elan|dolby|waves|"
                           r"lenovo|hp |hp inc|hewlett|dell|asus|asustek|acer|msi|micro-star|qualcomm|mediatek|broadcom)", re.I)


def app_source(app, osdate=""):
    """Kelompok aplikasi: 'bawaan' (ikut Windows/pabrikan), 'store' (dari Microsoft Store), 'luar' (installer dari luar)."""
    name, pub = app.get("name") or "", (app.get("publisher") or "").strip()
    if app.get("kind") == "store":
        if app.get("provisioned"):
            return "bawaan"
        if "provisioned" not in app and pub.lower().startswith("microsoft"):  # data agen lama
            return "bawaan"
        return "store"
    if SYSTEM_NAME.search(name) or OEM_PUBLISHER.match(pub):
        return "bawaan"
    if app.get("kind") == "shortcut":
        return "luar"  # tidak terdaftar di Windows: portable / dipasang sendiri, selalu perlu diperiksa
    d = app.get("date") or ""
    if osdate and re.fullmatch(r"\d{8}", d) and re.fullmatch(r"\d{8}", osdate):
        try:
            if abs(time.mktime(time.strptime(d, "%Y%m%d")) - time.mktime(time.strptime(osdate, "%Y%m%d"))) <= 2 * 86400:
                return "bawaan"
        except ValueError:
            pass
    return "luar"


def user_installed(app):
    """Terpasang di profil satu akun (tanpa hak admin) — biasanya dipasang sendiri oleh siswa."""
    i = str(app.get("id", ""))
    if app.get("kind") == "shortcut":
        return (app.get("scope") or "Semua pengguna") != "Semua pengguna"
    return app.get("kind") != "store" and (i.startswith("U:") or i.startswith("U32:"))


def rule_pattern_for(app):
    """Pola aturan dari nama aplikasi. Nama akun di dalam nama aplikasi (mis. 'Roblox Player for DKV')
    diganti '*' supaya aturan berlaku untuk akun mana pun di komputer mana pun."""
    name = clean_text(app.get("name"))
    user = clean_text(app.get("scope")) if user_installed(app) else ""
    if user and len(user) >= 2:
        new = re.sub(r"(?i)(?<![\w])" + re.escape(user) + r"(?![\w])", "*", name)
        if new != name and re.sub(r"[*?\s]", "", new):
            return re.sub(r"\*+", "*", new)
    return name


def generalize_rules(apps):
    """Aturan lama yang terlanjur memuat nama akun (dibuat sebelum ada rule_pattern_for) diubah jadi berpola '*'."""
    changed = []
    for r in CFG.get("app_rules", []):
        for a in apps:
            if r["pattern"].lower() == clean_text(a.get("name")).lower():
                new = rule_pattern_for(a)
                if new != r["pattern"] and not any(x["pattern"].lower() == new.lower() for x in CFG["app_rules"]):
                    changed.append((r["pattern"], new))
                    r["pattern"] = new
                break
    if changed:
        save_config(CFG)
        for old, new in changed:
            write_log("otomatis", "aturan-aplikasi", f"{old} → {new}", "-")
    return changed


def note_failure(dev_id, app, ok, msg, by):
    with SCAN_LOCK:
        s = SCANS.get(dev_id)
        if s is None:
            return
        failed = s.setdefault("failed", {})
        if ok:
            failed.pop(app["id"], None)
        elif app["id"] not in s.get("dismissed", []):
            failed[app["id"]] = {"name": app.get("name", app["id"]), "msg": msg, "time": int(time.time()), "by": by}
        save_scans()


def failures():
    out = []
    for d in CFG.get("devices", []):
        s = SCANS.get(d["id"]) or {}
        present = {a.get("id") for a in s.get("apps", [])}
        for aid, f in (s.get("failed") or {}).items():
            if aid in present:
                out.append((d, aid, f))
    return sorted(out, key=lambda x: -x[2]["time"])


def load_scans():
    global SCANS
    try:
        with open(SCAN_PATH, encoding="utf-8") as f:
            SCANS = json.load(f)
        for s in SCANS.values():
            for a in s.get("apps", []):
                clean_app(a)
    except (FileNotFoundError, ValueError):
        SCANS = {}


def save_scans():
    tmp = SCAN_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(SCANS, f, ensure_ascii=False)
    os.replace(tmp, SCAN_PATH)


def rule_regex(pattern):
    p = pattern.strip().lower()
    if "*" not in p and "?" not in p:
        p = f"*{p}*"
    return re.compile(fnmatch.translate(p), re.I)


def match_rule(app):
    for r in CFG.get("app_rules", []):
        if rule_regex(r["pattern"]).match(clean_text(app.get("name", ""))):
            return r
    return None


def flagged(dev_id):
    s = SCANS.get(dev_id) or {}
    return [(a, r) for a in s.get("apps", []) for r in [match_rule(a)] if r]


def scan_device(dev, user="otomatis", auto=True):
    """Pindai satu komputer, simpan hasilnya, lalu jalankan aturan hapus otomatis. Mengembalikan pesan ringkas."""
    if dev["id"] in SCAN_BUSY:
        return "Komputer ini sedang dipindai."
    SCAN_BUSY.add(dev["id"])
    try:
        try:
            res = agent_cmd(dev, user, {"action": "scan"}, timeout=90)
            apps = sorted((clean_app(a) for a in res.get("apps") or []), key=lambda a: (a.get("name") or "").lower())
            entry = {"time": int(time.time()), "apps": apps, "error": None, "osdate": str(res.get("osdate") or "")}
            if res.get("version"):
                set_agent_version(dev, int(res["version"]))
        except AgentOld:
            set_agent_version(dev, 1)
            entry = {"time": int(time.time()), "apps": (SCANS.get(dev["id"]) or {}).get("apps", []),
                     "error": "Agen versi lama — klik Agen di Pengaturan lalu jalankan ulang perintahnya di komputer ini."}
        except Exception as e:
            entry = {"time": int(time.time()), "apps": (SCANS.get(dev["id"]) or {}).get("apps", []), "error": agent_error(e)}
        with SCAN_LOCK:
            old = SCANS.get(dev["id"]) or {}
            present = {a.get("id") for a in entry["apps"]}
            entry["auto"] = old.get("auto", [])
            entry.setdefault("osdate", old.get("osdate", ""))
            # kegagalan / abaikan untuk aplikasi yang sudah tidak ada dibuang
            entry["failed"] = {k: v for k, v in (old.get("failed") or {}).items() if k in present}
            entry["dismissed"] = [k for k in old.get("dismissed", []) if k in present]
            SCANS[dev["id"]] = entry
            save_scans()
        if not entry["error"]:
            with CFG_LOCK:
                generalize_rules(entry["apps"])
        if entry["error"]:
            return f"Gagal memindai {dev['name']}: {entry['error']}"
        n_flag = len(flagged(dev["id"]))
        removed = run_auto_rules(dev) if auto else []
        err = sync_blocks(dev, user)
        msg = f"{dev['name']}: {len(entry['apps'])} aplikasi, {n_flag} cocok aturan."
        if removed:
            msg += f" Dihapus otomatis: {', '.join(removed)}."
        if err:
            msg += " " + err
        return msg
    finally:
        SCAN_BUSY.discard(dev["id"])


def uninstall_app(dev, app_id, user, mode="uninstall"):
    try:
        r = agent_cmd(dev, user, {"action": "uninstall", "id": app_id}, timeout=240)
    except AgentOld:
        return False, "Agen versi lama — pasang ulang agen di komputer ini."
    except Exception as e:
        return False, agent_error(e)  # komputer tidak terjangkau: bukan kegagalan uninstall
    ok, msg = bool(r.get("ok")), str(r.get("msg") or "")
    short = msg if len(msg) <= 90 else msg[:90].rsplit(" ", 1)[0] + "…"
    write_log(user, mode if ok else mode + "-gagal", f"{dev['id']}:{short}", "-")
    app = next((a for a in (SCANS.get(dev["id"]) or {}).get("apps", []) if a.get("id") == app_id), {"id": app_id})
    note_failure(dev["id"], app, ok, msg, user)
    if ok:  # hapus dari hasil pindai tanpa menunggu pindai ulang
        with SCAN_LOCK:
            s = SCANS.get(dev["id"])
            if s:
                s["apps"] = [a for a in s["apps"] if a.get("id") != app_id]
                save_scans()
    return ok, msg


def run_auto_rules(dev):
    removed = []
    for app, rule in flagged(dev["id"]):
        if not rule.get("auto") or PROTECTED.search(app.get("name", "")):
            continue
        if app["id"] in (SCANS.get(dev["id"]) or {}).get("dismissed", []):
            continue
        key = (dev["id"], app["id"])
        if time.time() - AUTO_FAIL.get(key, 0) < AUTO_RETRY:
            continue
        ok, msg = uninstall_app(dev, app["id"], "otomatis", "hapus-otomatis")
        with SCAN_LOCK:
            s = SCANS.get(dev["id"])
            if s is not None:
                s.setdefault("auto", []).append({"time": int(time.time()), "name": app["name"], "ok": ok, "msg": msg})
                s["auto"] = s["auto"][-20:]
                save_scans()
        if ok:
            removed.append(app["name"])
        else:
            AUTO_FAIL[key] = time.time()
    return removed


BLOCK_MIN_VERSION = 11   # agen mulai versi ini bisa memblokir aplikasi
BLOCK_RESYNC = 6 * 3600  # kirim ulang daftar blokir minimal tiap 6 jam (memulihkan bila diubah manual)


def block_wanted(dev_id):
    """ID aplikasi di komputer ini yang harus diblokir: aturan Blokir, atau aturan Hapus otomatis yang gagal menghapusnya."""
    sd = SCANS.get(dev_id) or {}
    failed, dismissed = sd.get("failed") or {}, set(sd.get("dismissed", []))
    return sorted(a["id"] for a, r in flagged(dev_id)
                  if a["id"] not in dismissed and not PROTECTED.search(a.get("name", ""))
                  and (r.get("block") or (r.get("auto") and a["id"] in failed)))


def sync_blocks(dev, user="otomatis", force=False):
    """Kirim daftar aplikasi yang diblokir ke agen (agen melepas blokir yang tidak ada di daftar)."""
    if int(dev.get("agent_version") or 0) < BLOCK_MIN_VERSION or dev["id"] not in SCANS:
        return None
    sd = SCANS[dev["id"]]
    want = block_wanted(dev["id"])
    sent = sd.get("blocked_ids")
    if sent is None and not want:
        return None  # belum pernah memblokir apa pun di komputer ini
    if not force and sent == want and time.time() - sd.get("block_time", 0) < BLOCK_RESYNC:
        return None
    try:
        r = agent_cmd(dev, user, {"action": "block", "apps": want}, timeout=120)
    except Exception as e:
        return f"Gagal memblokir di {dev['name']}: {agent_error(e)}"
    blocked = {k: int(v or 0) for k, v in (r.get("blocked") or {}).items() if k in want}
    with SCAN_LOCK:
        sd = SCANS.get(dev["id"])
        if sd is not None:
            sd.update(blocked=blocked, blocked_ids=want, block_time=int(time.time()))
            save_scans()
    if sent != want:
        names = {a["id"]: a["name"] for a in sd.get("apps", [])}
        write_log(user, "blokir-aplikasi", f"{dev['id']}:" + (", ".join(names.get(i, i) for i in want) or "semua blokir dilepas"), "-")
    return None


def scan_all(user="otomatis", only_due=False):
    minutes = int(CFG.get("scan_minutes", 60))
    for dev in list(CFG.get("devices", [])):
        if not dev.get("agent_secret") or not dev.get("ip"):
            continue
        last = (SCANS.get(dev["id"]) or {}).get("time", 0)
        if only_due and time.time() - last < minutes * 60:
            continue
        if not agent_ping(dev)[0]:  # komputer mati / agen belum jalan: lewati, coba lagi nanti
            continue
        try:
            scan_device(dev, user)
        except Exception as e:
            print("pindai gagal", dev["id"], e, file=sys.stderr)


BOOT_SEEN = {}      # id komputer -> menyala saat dicek terakhir (True/False)
BOOT_PENDING = {}   # id komputer -> waktu terdeteksi baru menyala, menunggu agen siap
BOOT_RUNNING = threading.Event()


def boot_scans():
    """Pindai komputer yang baru menyala (sebelumnya mati), tanpa menunggu jadwal pindai."""
    devs = [d for d in CFG.get("devices", []) if d.get("agent_secret") and d.get("ip")]
    st = all_status(devs)
    now = time.time()
    for d in devs:
        on, was = st.get(d["id"]) is True, BOOT_SEEN.get(d["id"])
        BOOT_SEEN[d["id"]] = on
        if on and was is False:  # panel baru mulai (belum tahu sebelumnya) tidak dihitung
            BOOT_PENDING[d["id"]] = now
        elif not on:
            BOOT_PENDING.pop(d["id"], None)
    if not CFG.get("scan_on_boot", True) or BOOT_RUNNING.is_set():
        return
    ready = []
    for did, t0 in list(BOOT_PENDING.items()):
        d = next((x for x in devs if x["id"] == did), None)
        if not d or now - t0 > 900:  # agen tidak kunjung siap dalam 15 menit: lupakan
            BOOT_PENDING.pop(did, None)
        elif did not in SCAN_BUSY and agent_ping(d)[0]:
            BOOT_PENDING.pop(did, None)
            ready.append(d)
    if ready:
        def run():
            try:
                with ThreadPoolExecutor(max_workers=min(4, len(ready))) as ex:
                    list(ex.map(lambda d: scan_device(d, "otomatis"), ready))
            finally:
                BOOT_RUNNING.clear()
        BOOT_RUNNING.set()
        threading.Thread(target=run, daemon=True).start()


def scanner_loop():
    while True:
        time.sleep(60)
        try:
            maintain_agents()
        except Exception as e:
            print("pembaruan agen:", e, file=sys.stderr)
        try:
            check_all_vms()
        except Exception as e:
            print("cek VM:", e, file=sys.stderr)
        try:
            boot_scans()
        except Exception as e:
            print("pindai saat menyala:", e, file=sys.stderr)
        try:
            if int(CFG.get("scan_minutes", 60)) > 0:
                scan_all(only_due=True)
        except Exception as e:
            print("pemindai otomatis:", e, file=sys.stderr)
        try:
            wp_check_all()
        except Exception as e:
            print("cek wallpaper:", e, file=sys.stderr)


# ------------------------------------------------------- versi & pembaruan agen
MIN_UPDATABLE = 4     # agen mulai versi ini bisa diperbarui dari panel


def template_version():
    try:
        with open(AGENT_TEMPLATE, encoding="utf-8") as f:
            m = re.search(r"^\$AgentVersion = (\d+)", f.read(), re.M)
        return int(m.group(1)) if m else 0
    except OSError:
        return 0


def agent_code(dev):
    """Kode agen saja (isi here-string $AgentCode dari pemasang), sudah terisi kunci/port/IP panel."""
    script = agent_script(dev)
    m = re.search(r"\$AgentCode = @'\r?\n(.*?)\r?\n'@", script, re.S)
    return m.group(1) if m else ""


def set_agent_version(dev, v):
    if dev.get("agent_version") != v:
        with CFG_LOCK:
            dev["agent_version"] = v
            save_config(CFG)


def agent_info_why(dev):
    """Alasan perintah bertanda tangan ke agen gagal (untuk Tes), atau '' bila berhasil."""
    try:
        agent_cmd(dev, "panel", {"action": "info"}, timeout=10)
        return ""
    except AgentOld:
        return ""
    except Exception as e:
        return agent_error(e)


def agent_info(dev):
    """Versi agen. 1 = belum punya perintah JSON, 3 = punya pindai tapi belum bisa diperbarui dari panel."""
    try:
        r = agent_cmd(dev, "panel", {"action": "info"}, timeout=10)
        return int(r.get("version") or 0)
    except AgentOld:
        return 1
    except urllib.error.HTTPError as e:
        return 3 if e.code == 400 else None
    except Exception:
        return None


def agent_update(dev, user="otomatis"):
    target = template_version()
    code = agent_code(dev)
    if not code:
        return False, "Template agen di server tidak terbaca."
    try:
        r = agent_cmd(dev, user, {"action": "update", "code": code}, timeout=30)
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode("utf-8-sig")).get("msg") or agent_error(e)
        except Exception:
            msg = agent_error(e)
        return False, msg
    except Exception as e:
        return False, agent_error(e)
    if not r.get("ok"):
        return False, str(r.get("msg") or "Pembaruan ditolak agen.")
    for _ in range(30):  # tunggu agen dimulai ulang
        time.sleep(2)
        v = agent_info(dev)
        if v == target:
            set_agent_version(dev, v)
            write_log(user, "perbarui-agen", f"{dev['id']}:versi {v}", "-")
            return True, f"Agen {dev['name']} diperbarui ke versi {v}."
    v = agent_info(dev)
    if v:
        set_agent_version(dev, v)
    return False, "Agen tidak kembali dengan versi baru (versi lama dipulihkan otomatis bila gagal). Lihat agent.log di komputer itu."


def maintain_agent(dev):
    if not dev.get("agent_secret") or not dev.get("ip") or not agent_ping(dev)[0]:
        return
    target = template_version()
    v = dev.get("agent_version")
    if v is None or v < target:
        v = agent_info(dev) or v
        if v:
            set_agent_version(dev, v)


def maintain_agents():
    devs = [d for d in list(CFG.get("devices", [])) if d.get("agent_secret") and d.get("ip")]
    if devs:
        with ThreadPoolExecutor(max_workers=min(16, len(devs))) as ex:
            list(ex.map(maintain_agent, devs))


def agent_badge(dev):
    if not dev.get("agent_secret"):
        return ""
    v, t = dev.get("agent_version"), template_version()
    if v is None:
        return ' <span class="tag">Agen</span>'
    if v < MIN_UPDATABLE:
        return f' <span class="tag warn" title="Agen ini belum bisa diperbarui dari panel">Agen v{v} · pasang ulang sekali</span>'
    if v < t:
        return f' <span class="tag warn">Agen v{v} · ada versi {t}</span>'
    return f' <span class="tag ok">Agen v{v}</span>'


# ------------------------------------------------------- update VM (SSH terkunci)
VM_TEMPLATE = os.path.join(BASE, "vm-update.sh")
SSH_DIR = os.path.join(BASE, "ssh")
SSH_KEY = os.path.join(SSH_DIR, "id_ed25519")
VM_STATE_PATH = os.environ.get("WOL_VMSTATE", os.path.join(BASE, "vm.json"))
VM_LOG_DIR = os.path.join(BASE, "vmlogs")
VMSTATE = {}          # id VM -> {"checked", "data", "error"}
VM_LOCK = threading.Lock()
VM_JOBS = {}          # id VM -> {"action", "start", "end", "rc", "by"}
VM_TOKENS = {}        # token pasang -> (id VM, kedaluwarsa)
# Aplikasi yang bisa dipasang di VM baru (kode harus sama dengan katalog app_catalog di vm-update.sh): kode, nama, IP usulan.
APP_CATALOG = (("pusat", "Pusat Sekolah", "192.168.10.20"), ("web", "Website Sekolah", "192.168.10.21"), ("jurnal", "Jurnal Guru", "192.168.10.22"),
               ("bk", "Bimbingan Konseling", "192.168.10.23"), ("tu", "Tata Usaha", "192.168.10.29"), ("pkl", "Manajemen PKL", "192.168.10.30"),
               ("tanggungan", "Tanggungan Siswa", "192.168.10.31"), ("backup", "Backup Master", "192.168.10.32"))
APP_NAMES = {k: n for k, n, _ in APP_CATALOG}
INSTALL_MIN_VERSION = 7   # wol-update mulai versi ini punya app-install & penanda VM baru (fresh)


class _ActionNames(dict):
    """Nama aksi VM; 'app-install <kode>' → 'Pasang <nama aplikasi>'."""
    def get(self, k, default=None):
        if isinstance(k, str) and k.startswith("app-install "):
            return "Pasang " + APP_NAMES.get(k.split(" ", 1)[1], k.split(" ", 1)[1])
        return super().get(k, default)


VM_ACTIONS = _ActionNames({"check": "Cek pembaruan", "os-upgrade": "Update OS", "app-update": "Update aplikasi", "reboot": "Reboot",
                           "self-update": "Perbarui wol-update"})
VM_SELF_UPDATE_MIN = 3   # wol-update mulai versi ini bisa memperbarui dirinya
# VM aplikasi sekolah (susunan IP 192.168.10.x, sama dengan Backup Master) untuk isian cepat "Tambah VM".
SCHOOL_VMS = (("Pusat Sekolah", "192.168.10.20"), ("Website Sekolah", "192.168.10.21"), ("Jurnal Guru", "192.168.10.22"),
              ("Bimbingan Konseling", "192.168.10.23"), ("Tata Usaha", "192.168.10.29"), ("Manajemen PKL", "192.168.10.30"),
              ("Tanggungan Siswa", "192.168.10.31"), ("WOL Panel", "192.168.10.13"), ("Backup Master", "192.168.10.32"))


def vm_template_version():
    try:
        with open(VM_TEMPLATE, encoding="utf-8") as f:
            m = re.search(r"^WOL_UPDATE_VERSION=(\d+)$", f.read(), re.M)
        return int(m.group(1)) if m else 0
    except OSError:
        return 0


def load_vmstate():
    global VMSTATE
    try:
        with open(VM_STATE_PATH, encoding="utf-8") as f:
            VMSTATE = json.load(f)
    except (FileNotFoundError, ValueError):
        VMSTATE = {}


def save_vmstate():
    tmp = VM_STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(VMSTATE, f, ensure_ascii=False)
    os.replace(tmp, VM_STATE_PATH)


def ensure_ssh_key():
    if not os.path.exists(SSH_KEY):
        os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wol-panel", "-f", SSH_KEY], check=True)
    with open(SSH_KEY + ".pub", encoding="utf-8") as f:
        return f.read().strip()


def ssh_cmd(vm, action):
    return ["ssh", "-i", SSH_KEY, "-p", str(int(vm.get("port", 22))),
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={os.path.join(SSH_DIR, 'known_hosts')}",
            "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR",
            f"{vm.get('user', 'root')}@{vm['host']}", action]


HOSTKEY_MSG = "Kunci host VM berubah (VM dibuat ulang / klon baru?). Klik Pakai VM baru bila memang VM ini dipasang ulang."


def forget_hostkey(vm):
    """Hapus kunci host lama VM dari known_hosts panel (VM dibuat ulang di IP yang sama)."""
    kh = os.path.join(SSH_DIR, "known_hosts")
    port = int(vm.get("port", 22))
    name = vm["host"] if port == 22 else f"[{vm['host']}]:{port}"
    if os.path.exists(kh):
        subprocess.run(["ssh-keygen", "-R", name, "-f", kh], capture_output=True, timeout=20)
        try:
            os.remove(kh + ".old")
        except OSError:
            pass


def ssh_error(text, rc):
    t = (text or "").strip().splitlines()
    last = t[-1] if t else ""
    if "Permission denied" in last:
        return "Kunci panel ditolak VM — jalankan perintah pasang di VM ini."
    if "Host key verification failed" in last or "REMOTE HOST IDENTIFICATION" in (text or ""):
        return HOSTKEY_MSG
    if "timed out" in last or "No route" in last or "Connection refused" in last:
        return "VM tidak terjangkau lewat SSH (mati, IP salah, atau SSH belum aktif)."
    if last.startswith("error="):
        return last[6:]
    return last or f"SSH gagal (kode {rc})."


def parse_kv(text):
    d = {"pkgs": [], "commits": []}
    for line in (text or "").splitlines():
        k, sep, v = line.partition("=")
        if not sep:
            continue
        if k == "pkg":
            p = v.split("|")
            if len(p) >= 4:
                d["pkgs"].append({"name": p[0], "from": p[1], "to": p[2], "src": p[3], "sec": "-security" in p[3]})
        elif k == "commit":
            p = v.split("|", 2)
            if len(p) == 3:
                d["commits"].append({"hash": p[0], "time": int(p[1] or 0), "msg": p[2]})
        elif k == "app_head":
            p = v.split("|", 2)
            d["app_head"] = {"hash": p[0], "time": int(p[1] or 0) if len(p) > 1 and p[1].isdigit() else 0,
                             "msg": p[2] if len(p) > 2 else ""} if v else None
        else:
            d[k] = v
    return d


def vm_check(vm, user="otomatis"):
    try:
        r = subprocess.run(ssh_cmd(vm, "check"), capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        err, data = "Cek melebihi 5 menit.", None
    else:
        data = parse_kv(r.stdout)
        err = None if r.returncode == 0 and data.get("host") else ssh_error(r.stderr + r.stdout, r.returncode)
    with VM_LOCK:
        st = VMSTATE.setdefault(vm["id"], {})
        st["checked"] = int(time.time())
        st["error"] = err
        if data and not err:
            st["data"] = data
            if health_from(data):
                st["health"] = health_from(data)
        save_vmstate()
    if data and not err:
        note_security(vm, data)
    return err


def vm_job_running(vm_id):
    j = VM_JOBS.get(vm_id)
    return bool(j and j.get("end") is None)


def vm_log_path(vm_id):
    return os.path.join(VM_LOG_DIR, f"{vm_id}.log")


def run_vm_job(vm, action, user, steps=None):
    """Jalankan aksi di VM di latar belakang; keluaran ditulis ke log agar bisa dipantau langsung.
    steps: beberapa aksi berurutan (Update semua); berhenti di langkah pertama yang gagal."""
    os.makedirs(VM_LOG_DIR, exist_ok=True)
    steps = list(steps or [action])
    job = {"action": steps[0], "start": int(time.time()), "end": None, "rc": None, "by": user}
    VM_JOBS[vm["id"]] = job

    def work():
        path = vm_log_path(vm["id"])
        rc = 0
        with open(path, "w", encoding="utf-8") as log:
            for i, act in enumerate(steps):
                job["action"] = act
                head = f"[{i + 1}/{len(steps)}] " if len(steps) > 1 else ""
                log.write(f"{'' if i == 0 else chr(10)}# {head}{VM_ACTIONS.get(act, act)} di {vm['name']} oleh {user} — {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                log.flush()
                try:
                    p = subprocess.Popen(ssh_cmd(vm, act), stdout=log, stderr=subprocess.STDOUT, text=True)
                    rc = p.wait(timeout=3600)
                except subprocess.TimeoutExpired:
                    p.kill()
                    rc = -1
                    log.write("\n[panel] Dihentikan: melebihi 60 menit.\n")
                except Exception as e:
                    rc = -1
                    log.write(f"\n[panel] Gagal menjalankan SSH: {e}\n")
                log.write(f"\n[panel] Selesai dengan kode {rc}.\n")
                log.flush()
                write_log(user, "vm-" + act + ("" if rc == 0 else "-gagal"), f"{vm['id']}:{vm['name']}", "-")
                if rc != 0:
                    if i + 1 < len(steps):
                        log.write(f"[panel] Langkah berikutnya dibatalkan karena {VM_ACTIONS.get(act, act)} gagal.\n")
                    break
        action = job["action"]
        # Pekerjaan selesai: catat SEKARANG agar halaman langsung berhenti menunggu (dan tidak hilang bila panel restart).
        job["rc"], job["end"] = rc, int(time.time())
        with VM_LOCK:
            st = VMSTATE.setdefault(vm["id"], {})
            st["last_job"] = {k: job[k] for k in ("action", "start", "end", "rc", "by")}
            if action != "reboot":
                st["rechecking"] = int(time.time())  # kartu: "Memperbarui status…" sampai Cek ulang selesai
            save_vmstate()
        if rc != 0:
            notify("failed", f"❌ {VM_ACTIONS.get(action, action)} di {vm['name']} gagal (kode {rc}) oleh {user}. Lihat log di WOL Panel → Server.")
        if action == "reboot":
            if rc == 0:
                wait_vm_back(vm)
            return
        if is_panel_vm(vm) and "app-update" in steps and rc == 0:
            return  # panel ini restart beberapa detik lagi; status diperbarui otomatis setelah hidup lagi (monitor_loop)
        try:
            if rc == 0 and any(a in ("app-update", "os-upgrade") or a.startswith("app-install ") for a in steps):
                time.sleep(5)  # beri waktu PHP-FPM/nginx selesai reload
                h = vm_health(vm)
                with open(path, "a", encoding="utf-8") as log:
                    if h.get("old"):
                        log.write("\n[panel] Cek aplikasi dilewati: wol-update di VM ini belum versi 6 (Perbarui wol-update).\n")
                    elif h.get("error"):
                        log.write(f"\n[panel] Cek aplikasi gagal: {h['error']}\n")
                    else:
                        prob = health_problem(h)
                        log.write(f"\n[panel] Cek aplikasi setelah update: {'BERMASALAH — ' + prob if prob else 'OK'}"
                                  f" (HTTP {h.get('http') or '-'}, layanan: {h.get('svc') or '-'})\n")
                note_health(vm, h, now=True)
            vm_check(vm, user)
        finally:
            with VM_LOCK:
                VMSTATE.setdefault(vm["id"], {}).pop("rechecking", None)
                save_vmstate()

    threading.Thread(target=work, daemon=True).start()


def is_panel_vm(vm):
    """VM tempat WOL Panel ini berjalan (update aplikasinya me-restart panel)."""
    app = ((VMSTATE.get(vm["id"]) or {}).get("data") or {}).get("app") or ""
    return app.rstrip("/").endswith("/wol-panel")


def vm_update_plan(vm):
    """Langkah update yang memang perlu untuk VM ini, berdasarkan hasil Cek terakhir."""
    st = VMSTATE.get(vm["id"]) or {}
    d = st.get("data") or {}
    if not d or st.get("error"):
        return []
    steps = []
    if VM_SELF_UPDATE_MIN <= int(d.get("version") or 0) < vm_template_version():
        steps.append("self-update")
    if int(d.get("upgradable") or 0) > 0:
        steps.append("os-upgrade")
    if d.get("app") and d.get("app_script") == "1" and d.get("app_behind") not in ("0", "?", None, ""):
        steps.append("app-update")
    return steps


def update_all_vms(user):
    """Update semua VM yang punya pembaruan. VM panel sendiri terakhir, setelah yang lain selesai."""
    plans = [(vm, vm_update_plan(vm)) for vm in list(CFG.get("vms", [])) if not vm_job_running(vm["id"])]
    plans = [(vm, st) for vm, st in plans if st]
    panel = [(vm, st) for vm, st in plans if is_panel_vm(vm)]
    for vm, st in plans:
        if (vm, st) not in panel:
            run_vm_job(vm, st[0], user, st)
    while any(vm_job_running(vm["id"]) for vm, _ in plans if (vm, _) not in panel):
        time.sleep(3)
    for vm, st in panel:
        run_vm_job(vm, st[0], user, st)


def vm_term_user(vm):
    """Tanya user terminal ke VM lewat 'wol-update status' dan simpan; None bila VM belum versi 4+."""
    try:
        r = subprocess.run(ssh_cmd(vm, "status"), capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return None
    tu = parse_kv(r.stdout).get("term_user") if r.returncode == 0 else None
    if tu:
        with VM_LOCK:
            VMSTATE.setdefault(vm["id"], {}).setdefault("data", {})["term_user"] = tu
            save_vmstate()
    return tu or None


AGENT_RUNNING = set()   # id VM yang sedang dicek agennya


def vm_agent_check(vm):
    """Periksa "agen" panel di VM: SSH terbuka, wol-update + kuncinya, versi & fitur, folder aplikasi,
    terminal web, dan aplikasi hidup. Hasil: daftar (status ok/warn/bad/info, judul, keterangan) di VMSTATE[...]['agent']."""
    items = []
    add = lambda st, judul, ket="": items.append({"st": st, "t": judul, "d": ket})
    port = int(vm.get("port", 22))
    # 1. jaringan
    try:
        with socket.create_connection((vm["host"], port), timeout=4):
            add("ok", f"SSH terbuka di {vm['host']}:{port}")
    except OSError as e:
        add("bad", f"SSH tidak terjangkau di {vm['host']}:{port}",
            "VM mati, IP salah, atau openssh-server belum aktif. " + (str(e)[:80] if str(e) else ""))
        return items
    # 2. agen wol-update lewat kunci update (forced command)
    try:
        r = subprocess.run(ssh_cmd(vm, "status"), capture_output=True, text=True, timeout=25)
        d = parse_kv(r.stdout) if r.returncode == 0 else {}
        err = None if d.get("version") or d.get("host") else ssh_error(r.stderr + r.stdout, r.returncode)
    except subprocess.TimeoutExpired:
        d, err = {}, "VM tidak menjawab dalam 25 detik."
    if err:
        hint = ("Server → kartu ini → Lainnya → Pasang ulang, lalu jalankan perintahnya di VM sebagai root."
                if "ditolak" in err else ("Klik Pakai VM baru di kartu ini." if err == HOSTKEY_MSG else ""))
        add("bad", "Agen wol-update tidak bisa dipakai", err + (" " + hint if hint else ""))
        return items
    ver, tv = int(d.get("version") or 0), vm_template_version()
    if ver and ver < tv:
        add("warn", f"Agen wol-update v{ver} (terbaru v{tv})",
            "Klik Perbarui wol-update di kartu ini." if ver >= VM_SELF_UPDATE_MIN else "Versi ini belum bisa memperbarui dirinya: Lainnya → Pasang ulang sekali.")
    else:
        add("ok", f"Agen wol-update v{ver or '?'} terpasang", f"Masuk dengan kunci update sebagai {vm.get('user', 'root')}.")
    fitur = [n for n, v in (("cek aplikasi", HEALTH_MIN_VERSION), ("pasang aplikasi", INSTALL_MIN_VERSION), ("log", LOG_MIN_VERSION), ("kinerja server", METRICS_MIN_VERSION)) if ver < v]
    if fitur:
        add("warn", "Sebagian fitur panel belum didukung agen", "Belum bisa: " + ", ".join(fitur) + ". Perbarui wol-update.")
    # 3. folder aplikasi
    if d.get("app"):
        add("ok" if d.get("app_script") == "1" else "warn", f"Folder aplikasi {d['app']}",
            "" if d.get("app_script") == "1" else "deploy/update.sh tidak ada — tombol Update aplikasi tidak muncul.")
    else:
        add("info", "Folder aplikasi tidak terdeteksi", "Hanya update OS. Bila aplikasi sudah dipasang, pastikan ada di /var/www/<nama>/deploy/update.sh.")
    # 4. terminal web
    tu = d.get("term_user") or ""
    if not vm.get("terminal"):
        add("info", "Terminal web tidak diizinkan", "Aktifkan lewat Lainnya → Izinkan terminal bila perlu.")
    elif not os.path.exists(TERM_KEY):
        add("bad", "Kunci terminal panel belum dibuat", "Klik Izinkan terminal lagi di kartu ini.")
    elif not tu:
        add("warn", "User terminal belum diketahui", "Agen versi lama: perbarui wol-update atau Pasang ulang.")
    else:
        try:
            t = subprocess.run(["ssh", "-i", TERM_KEY, "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                                "-o", f"UserKnownHostsFile={os.path.join(SSH_DIR, 'known_hosts')}", "-o", "ConnectTimeout=8",
                                "-o", "LogLevel=ERROR", f"{tu}@{vm['host']}", "true"], capture_output=True, text=True, timeout=20)
            terr = None if t.returncode == 0 else ssh_error(t.stderr, t.returncode)
        except subprocess.TimeoutExpired:
            terr = "tidak menjawab dalam 20 detik"
        if terr:
            add("bad", f"Terminal ditolak untuk {tu}",
                ("Kunci terminal belum ada di VM. " if "ditolak" in terr else terr + ". ")
                + "Lainnya → Pasang ulang, jalankan perintahnya di VM, pastikan muncul \"Terminal web DIIZINKAN\".")
        else:
            add("ok", f"Terminal bisa masuk sebagai {tu}", "root lewat sudo -i" if tu != "root" else "")
    # 5. aplikasi hidup
    if d.get("app") and ver >= HEALTH_MIN_VERSION:
        try:
            h = health_from(parse_kv(subprocess.run(ssh_cmd(vm, "health"), capture_output=True, text=True, timeout=40).stdout))
        except subprocess.TimeoutExpired:
            h = None
        masalah = health_problem(h) if h else "tidak ada jawaban"
        add("ok" if h and not masalah else "bad", "Aplikasi berjalan" if h and not masalah else "Aplikasi bermasalah", masalah or (h or {}).get("url", ""))
    return items


def run_agent_check(vm):
    AGENT_RUNNING.add(vm["id"])
    try:
        items = vm_agent_check(vm)
    except Exception as e:
        items = [{"st": "bad", "t": "Cek agen gagal", "d": str(e)[:200]}]
    finally:
        AGENT_RUNNING.discard(vm["id"])
    with VM_LOCK:
        VMSTATE.setdefault(vm["id"], {})["agent"] = {"time": int(time.time()), "items": items}
        save_vmstate()


def agent_summary_tag(vm_id):
    if vm_id in AGENT_RUNNING:
        return '<span class="pill wait" data-cepat="1"><span class="dot"></span><span>Mengecek agen…</span></span>'
    a = (VMSTATE.get(vm_id) or {}).get("agent")
    if not a or time.time() - a["time"] > 86400:
        return ""
    bad = sum(1 for i in a["items"] if i["st"] == "bad")
    warn = sum(1 for i in a["items"] if i["st"] == "warn")
    if bad:
        return f'<span class="tag bad">Agen: {bad} masalah</span>'
    return f'<span class="tag warn">Agen: {warn} peringatan</span>' if warn else '<span class="tag ok">Agen OK</span>'


def agent_report_html(vm_id):
    a = (VMSTATE.get(vm_id) or {}).get("agent")
    if not a or vm_id in AGENT_RUNNING:
        return ""
    ikon = {"ok": ("✓", "var(--ok)"), "warn": ("!", "var(--warn)"), "bad": ("✗", "var(--err)"), "info": ("i", "var(--mut)")}
    rows = "".join(f'<li style="display:flex;gap:8px;padding:4px 0"><b style="color:{ikon[i["st"]][1]};width:14px;flex:none;text-align:center">{ikon[i["st"]][0]}</b>'
                   f'<span>{E(i["t"])}' + (f'<br><span class="mut small">{E(i["d"])}</span>' if i.get("d") else "") + '</span></li>'
                   for i in a["items"])
    buka = " open" if any(i["st"] in ("bad", "warn") for i in a["items"]) else ""
    return (f'<details class="agentrep" style="margin-top:10px"{buka}><summary class="small" style="cursor:pointer">'
            f'Hasil cek agen · {E(time.strftime("%d/%m %H:%M", time.localtime(a["time"])))}</summary>'
            f'<ul style="list-style:none;margin:6px 0 0;padding:0" class="small">{rows}</ul></details>')


def wait_vm_back(vm):
    """Setelah reboot: tandai 'sedang restart', lalu cek berkala sampai VM bisa dijangkau lagi (maks. 10 menit)."""
    with VM_LOCK:
        VMSTATE.setdefault(vm["id"], {})["rebooting"] = int(time.time())
        save_vmstate()
    time.sleep(20)
    for _ in range(20):
        if vm_check(vm, "otomatis") is None:
            break
        time.sleep(30)
    with VM_LOCK:
        VMSTATE.setdefault(vm["id"], {}).pop("rebooting", None)
        save_vmstate()


CHECK_ALL = {}           # tombol "Cek semua": {"start", "end", "by", "ids", "names", "cur", "res": {id: {"ok","msg","t"}}, "skip": {id: alasan}}
CHECK_ALL_LOCK = threading.Lock()
CHECK_ALL_SHOW = 900    # detik: tanda "Sudah dicek" tetap tampil setelah Cek semua selesai


def check_all_active():
    return bool(CHECK_ALL) and CHECK_ALL.get("end") is None


def check_all_begin(user):
    """Siapkan antrean Cek semua (langsung tampil di halaman). False bila masih ada Cek semua yang berjalan."""
    with CHECK_ALL_LOCK:
        if check_all_active():
            return False
        vms = list(CFG.get("vms", []))
        CHECK_ALL.clear()
        CHECK_ALL.update({"start": int(time.time()), "end": None, "by": user, "ids": [v["id"] for v in vms],
                          "names": {v["id"]: v["name"] for v in vms}, "cur": None, "res": {}, "skip": {}})
    return True


def check_all_vms(only_due=True, track=False):
    """Cek VM satu per satu. track=True (tombol Cek semua, setelah check_all_begin): kemajuan per VM dicatat di CHECK_ALL."""
    hours = float(CFG.get("vm_check_hours", 6))
    vms = [v for v in CFG.get("vms", []) if not track or v["id"] in CHECK_ALL.get("ids", [])]
    try:
        for vm in vms:
            last = (VMSTATE.get(vm["id"]) or {}).get("checked", 0)
            if not track and only_due and (hours <= 0 or time.time() - last < hours * 3600):
                continue
            if vm_job_running(vm["id"]):
                if track:
                    CHECK_ALL["skip"][vm["id"]] = "sedang ada proses"
                continue
            if track:
                CHECK_ALL["cur"] = vm["id"]
            try:
                err = vm_check(vm)
            except Exception as e:
                err = str(e)[:200]
                print("cek VM gagal", vm["id"], e, file=sys.stderr)
            if track:
                CHECK_ALL["res"][vm["id"]] = {"ok": not err, "msg": err or "", "t": int(time.time())}
    finally:
        if track:
            CHECK_ALL["cur"] = None
            CHECK_ALL["end"] = int(time.time())
    return True


def check_all_state(vm_id):
    """Status VM dalam Cek semua terakhir: antre / cek / ok / gagal / lewat, atau None (tidak ada / sudah lama)."""
    c = CHECK_ALL
    if not c or vm_id not in c.get("ids", []):
        return None
    if c.get("end") and time.time() - c["end"] > CHECK_ALL_SHOW:
        return None
    if vm_id in c["res"]:
        return "ok" if c["res"][vm_id]["ok"] else "gagal"
    if vm_id in c["skip"]:
        return "lewat"
    if c.get("end"):
        return None
    return "cek" if c.get("cur") == vm_id else "antre"


def check_all_badge(vm_id):
    s = check_all_state(vm_id)
    if not s:
        return ""
    r = CHECK_ALL["res"].get(vm_id) or {}
    jam = time.strftime("%H:%M", time.localtime(r["t"])) if r.get("t") else ""
    return {
        "cek": '<span class="pill wait" data-cepat="1"><span class="dot"></span><span>Sedang dicek…</span></span>',
        "antre": '<span class="pill wait" data-cepat="1"><span class="dot"></span><span>Menunggu giliran cek</span></span>',
        "ok": f'<span class="tag ok">✓ Sudah dicek {jam}</span>',
        "gagal": f'<span class="tag bad" title="{E(r.get("msg", ""))}">✗ Gagal dicek {jam}</span>',
        "lewat": '<span class="tag">Dilewati — sedang ada proses</span>',
    }[s]


def check_all_banner():
    """Ringkasan Cek semua di atas daftar server: berapa yang sudah, sedang, dan belum dicek."""
    c = CHECK_ALL
    if not c or (c.get("end") and time.time() - c["end"] > CHECK_ALL_SHOW):
        return ""
    ids = [i for i in c["ids"] if i in c["names"]]
    ikon = {"ok": "✓", "gagal": "✗", "cek": "…", "antre": "○", "lewat": "–"}
    chips = "".join(f'<span class="tag {"ok" if st == "ok" else "bad" if st == "gagal" else "warn" if st == "cek" else ""}" '
                    f'title="{E((c["res"].get(i) or {}).get("msg") or c["skip"].get(i, ""))}">'
                    f'{ikon[st]} {E(c["names"][i])}</span>'
                    for i in ids for st in [check_all_state(i) or "antre"])
    selesai = len(c["res"]) + len(c["skip"])
    gagal = [c["names"].get(i, i) for i, r in c["res"].items() if not r["ok"]]
    if c.get("end"):
        head = (f'<b>Cek semua selesai</b> · {time.strftime("%H:%M", time.localtime(c["end"]))} · '
                f'{len(c["res"]) - len(gagal)} berhasil' + (f', {len(gagal)} gagal' if gagal else "")
                + (f', {len(c["skip"])} dilewati' if c["skip"] else ""))
    else:
        cur = c["names"].get(c.get("cur") or "", "")
        head = (f'<span class="pill wait" data-cepat="1"><span class="dot"></span><span>Cek semua berjalan</span></span> '
                f'<b>{selesai} dari {len(ids)} server</b> sudah dicek' + (f' · sedang: {E(cur)}' if cur else ""))
    return (f'<div class="card" id="cekSemua" style="margin-bottom:12px"><div class="small">{head}</div>'
            f'<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">{chips}</div>'
            '<p class="mut small" style="margin:8px 0 0">✓ sudah dicek · ✗ gagal (arahkan kursor ke tanda di kartu untuk alasannya) · … sedang dicek · ○ menunggu giliran</p></div>')


# ------------------------------------------------------- kesehatan aplikasi, status backup, notifikasi
HEALTH_MIN_VERSION = 6   # wol-update mulai versi ini punya perintah "health"
BM_STATE = {}            # {"time", "apps": [...], "error", "notify_error", "notify_time"}
MON = {}                 # id VM -> {"fail": n gagal SSH berturut, "down": bool, "hbad": n, "hdown": bool}
MON_LOCK = threading.Lock()
BM_REFRESH = 600         # detik


def health_from(d):
    """Ambil hasil cek aplikasi dari keluaran wol-update (health / check)."""
    if "health_ok" not in d:
        return None
    return {"time": int(time.time()), "ok": d.get("health_ok") == "1", "http": d.get("health_http", ""),
            "url": d.get("health_url", ""), "svc": d.get("health_svc", "")}


def health_problem(h):
    """Kalimat singkat masalah aplikasi, '' bila sehat."""
    if not h:
        return ""
    if h.get("error"):
        return h["error"]
    kata = {"failed": "gagal", "inactive": "mati", "activating": "sedang mulai", "deactivating": "sedang berhenti"}
    bad = [x.split(":", 1)[0] + " " + kata.get(x.split(":", 1)[1], x.split(":", 1)[1] or "tidak aktif")
           for x in (h.get("svc") or "").split(",") if ":" in x and not x.endswith(":active")]
    code = h.get("http") or ""
    if code and code != "200":
        bad.insert(0, "halaman aplikasi tidak menjawab" if code in ("000", "") else f"halaman aplikasi HTTP {code}")
    return ", ".join(bad) if bad or not h.get("ok") else ""


def vm_health(vm):
    """Cek aplikasi hidup lewat 'wol-update health' (layanan + halaman /up). Hasil disimpan di VMSTATE[...]['health']."""
    try:
        r = subprocess.run(ssh_cmd(vm, "health"), capture_output=True, text=True, timeout=45)
    except subprocess.TimeoutExpired:
        h = {"time": int(time.time()), "error": "Cek aplikasi melebihi 45 detik."}
    else:
        d = parse_kv(r.stdout)
        h = health_from(d) if r.returncode == 0 else None
        if not h:
            err = ssh_error(r.stderr + r.stdout, r.returncode)
            h = {"time": int(time.time()), "error": err, "old": "tidak dikenal" in err}
    with VM_LOCK:
        VMSTATE.setdefault(vm["id"], {})["health"] = h
        save_vmstate()
    return h


def bm_ready():
    return bool(CFG.get("bm_url") and CFG.get("bm_key"))


def bm_call(method, path, data=None, timeout=10):
    """Panggil API Backup Master (kunci Bearer). Mengembalikan JSON; melempar Exception berisi pesan yang bisa dibaca."""
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(CFG["bm_url"].rstrip("/") + path, data=body, method=method, headers={
        "Authorization": "Bearer " + CFG["bm_key"], "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "wol-panel"})
    try:
        with NO_PROXY.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error") or ""
        except Exception:
            msg = ""
        raise RuntimeError({401: "kunci API salah", 403: "IP panel tidak diizinkan (BM_API_IP)", 404: "API Backup Master belum aktif (BM_API_KUNCI)"}
                           .get(e.code, msg or f"HTTP {e.code}")) from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RuntimeError(f"Backup Master tidak terjangkau ({getattr(e, 'reason', e)})") from None


def bm_refresh():
    if not bm_ready():
        BM_STATE.clear()
        return
    try:
        apps = bm_call("GET", "/api/status").get("aplikasi") or []
        BM_STATE.update(time=int(time.time()), apps=apps, error=None)
    except RuntimeError as e:
        BM_STATE.update(time=int(time.time()), error=str(e))


def vm_backup(vm):
    """Status backup VM ini dari Backup Master (dicocokkan lewat IP sumber), atau None."""
    for a in BM_STATE.get("apps") or []:
        if a.get("host") and a["host"] == vm["host"]:
            return a
    return None


def notify(event, text):
    """Kirim notifikasi lewat Backup Master → Telegram (latar belakang; gagal tidak menghentikan apa pun)."""
    if not bm_ready() or not (CFG.get("notify") or {}).get(event):
        return

    def go():
        try:
            bm_call("POST", "/api/notifikasi", {"teks": text, "dari": "WOL Panel"}, timeout=20)
            BM_STATE.update(notify_error=None, notify_time=int(time.time()))
        except RuntimeError as e:
            BM_STATE.update(notify_error=str(e), notify_time=int(time.time()))
            print("notifikasi gagal:", e, file=sys.stderr)
    threading.Thread(target=go, daemon=True).start()


def note_security(vm, d):
    """Beri tahu sekali per jumlah update keamanan yang baru terlihat."""
    sec, up = int(d.get("security") or 0), int(d.get("upgradable") or 0)
    with VM_LOCK:
        st = VMSTATE.setdefault(vm["id"], {})
        last = st.get("notif_sec", 0)
        st["notif_sec"] = sec
    if sec > 0 and sec != last:
        notify("security", f"🔒 {vm['name']}: {sec} update keamanan OS menunggu ({up} paket). Buka WOL Panel → Server untuk update.")


def note_health(vm, h, now=False):
    """Hitung hasil cek aplikasi; beri tahu setelah 2 kali bermasalah berturut-turut (atau langsung bila now) dan saat pulih."""
    if not h or h.get("old") or (h.get("error") and not now):
        return
    prob = health_problem(h)
    with MON_LOCK:
        m = MON.setdefault(vm["id"], {})
        m["hbad"] = m.get("hbad", 0) + 1 if prob else 0
        if prob and not m.get("hdown") and (now or m["hbad"] >= 2):
            m["hdown"] = True
            msg = f"⚠️ Aplikasi di {vm['name']} ({vm['host']}) bermasalah: {prob}."
        elif not prob and m.get("hdown"):
            m["hdown"] = False
            msg = f"✅ Aplikasi di {vm['name']} sudah normal lagi."
        else:
            return
    notify("health", msg)


def monitor_vms():
    """Tiap menit: VM terjangkau? (beri tahu setelah ±3 menit mati). Cek aplikasi tiap health_minutes. Status backup tiap 10 menit."""
    vms = [v for v in CFG.get("vms", []) if not vm_job_running(v["id"])
           and time.time() - (VMSTATE.get(v["id"]) or {}).get("rebooting", 0) > 900]
    up = vm_online_all()
    for vm in vms:
        ok = up.get(vm["id"], False)
        msg = None
        with MON_LOCK:
            m = MON.setdefault(vm["id"], {})
            if ok:
                if m.get("down"):
                    msg = f"✅ {vm['name']} ({vm['host']}) kembali terjangkau."
                m["fail"], m["down"] = 0, False
            else:
                m["fail"] = m.get("fail", 0) + 1
                if m["fail"] == 3 and not m.get("down"):
                    m["down"] = True
                    msg = f"🔴 {vm['name']} ({vm['host']}) tidak terjangkau sejak ±3 menit (SSH port {int(vm.get('port', 22))})."
        if msg:
            notify("down", msg)
    try:
        collect_metrics(vms, up)
    except Exception as e:
        print("kinerja server:", e, file=sys.stderr)
    every = int(CFG.get("health_minutes", 5)) * 60
    for vm in vms:
        st = VMSTATE.get(vm["id"]) or {}
        h = st.get("health") or {}
        ver = int((st.get("data") or {}).get("version") or 0)
        if every <= 0 or not up.get(vm["id"]) or time.time() - h.get("time", 0) < every:
            continue
        if (h.get("old") or (ver and ver < HEALTH_MIN_VERSION)) and time.time() - h.get("time", 0) < 6 * 3600:
            continue  # wol-update lama: coba lagi tiap 6 jam (mungkin sudah diperbarui)
        try:
            note_health(vm, vm_health(vm))
        except Exception as e:
            print("cek aplikasi", vm["id"], e, file=sys.stderr)
    if bm_ready() and time.time() - BM_STATE.get("time", 0) >= BM_REFRESH:
        bm_refresh()


# ------------------------------------------------------- kinerja server (CPU, RAM, disk, jaringan)
METRICS_MIN_VERSION = 11      # wol-update mulai versi ini punya perintah "metrics"
METRICS_PATH = os.environ.get("WOL_METRICS", os.path.join(BASE, "metrics.json"))
METRICS_HIST_EVERY = 300      # satu titik grafik tiap 5 menit
METRICS_HIST_MAX = 288        # 24 jam
METRICS = {}                  # id VM -> {"last": {...}, "hist": [[waktu, cpu, ram%, disk%], ...]}
METRICS_LOCK = threading.Lock()


def load_metrics():
    global METRICS
    try:
        with open(METRICS_PATH, encoding="utf-8") as f:
            METRICS = json.load(f)
    except (FileNotFoundError, ValueError):
        METRICS = {}


def save_metrics():
    tmp = METRICS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(METRICS, f)
    os.replace(tmp, METRICS_PATH)


def pct(used, total):
    try:
        return round(100 * float(used) / float(total), 1) if float(total) > 0 else None
    except (TypeError, ValueError):
        return None


def vm_metrics(vm):
    """Ambil kinerja VM lewat 'wol-update metrics' dan simpan ke METRICS."""
    try:
        r = subprocess.run(ssh_cmd(vm, "metrics"), capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        return None
    d = parse_kv(r.stdout)
    if r.returncode != 0 or "mem_total" not in d:
        return None
    now = int(time.time())
    num = lambda k: int(d[k]) if str(d.get(k, "")).isdigit() else None
    last = {"time": now, "cpu": num("cpu"), "cores": num("cores") or 1, "load": (d.get("load") or "").split()[:3],
            "mem_total": num("mem_total"), "mem_used": num("mem_used"), "swap_total": num("swap_total"), "swap_used": num("swap_used"),
            "disk_total": num("disk_total"), "disk_used": num("disk_used"), "uptime": num("uptime"),
            "net_if": d.get("net_if", ""), "net_rx": num("net_rx"), "net_tx": num("net_tx")}
    with METRICS_LOCK:
        m = METRICS.setdefault(vm["id"], {"hist": []})
        prev = m.get("last") or {}
        dt = now - prev.get("time", 0)
        if prev.get("net_if") == last["net_if"] and 0 < dt < 600 and last["net_rx"] is not None and prev.get("net_rx") is not None \
                and last["net_rx"] >= prev["net_rx"] and last["net_tx"] >= prev["net_tx"]:
            last["rx_rate"] = (last["net_rx"] - prev["net_rx"]) / dt
            last["tx_rate"] = (last["net_tx"] - prev["net_tx"]) / dt
        m["last"] = last
        hist = m.setdefault("hist", [])
        if not hist or now - hist[-1][0] >= METRICS_HIST_EVERY:
            hist.append([now, last["cpu"], pct(last["mem_used"], last["mem_total"]), pct(last["disk_used"], last["disk_total"])])
            del hist[:-METRICS_HIST_MAX]
            save_metrics()
    return last


def collect_metrics(vms, up):
    todo = [v for v in vms if up.get(v["id"])
            and int(((VMSTATE.get(v["id"]) or {}).get("data") or {}).get("version") or 0) >= METRICS_MIN_VERSION]
    if todo:
        with ThreadPoolExecutor(max_workers=min(8, len(todo))) as ex:
            list(ex.map(vm_metrics, todo))


def monitor_loop():
    time.sleep(8)
    for vm in list(CFG.get("vms", [])):  # Cek ulang yang terputus karena panel restart (mis. update panel sendiri)
        if (VMSTATE.get(vm["id"]) or {}).get("rechecking"):
            try:
                vm_check(vm)
            except Exception as e:
                print("cek ulang", vm["id"], e, file=sys.stderr)
            with VM_LOCK:
                VMSTATE.setdefault(vm["id"], {}).pop("rechecking", None)
                save_vmstate()
    time.sleep(12)
    while True:
        try:
            monitor_vms()
        except Exception as e:
            print("pemantau VM:", e, file=sys.stderr)
        time.sleep(60)


def vm_status_tags(vm):
    """Tanda kesehatan aplikasi & backup (dari Backup Master) untuk kartu VM."""
    st = VMSTATE.get(vm["id"]) or {}
    tags = []
    h = st.get("health")
    if h and h.get("old"):
        tags.append('<span class="tag" title="Cek aplikasi butuh wol-update versi 6">Cek aplikasi: perbarui wol-update</span>')
    elif h and not h.get("error"):
        prob = health_problem(h)
        title = E(f"{h.get('url', '')} · {h.get('svc', '')} · dicek {fmt_age(h.get('time'))}")
        tags.append(f'<span class="tag bad" title="{title}">Aplikasi bermasalah: {E(prob)}</span>' if prob else
                    f'<span class="tag ok" title="{title}">Aplikasi OK</span>')
    if bm_ready():
        b = vm_backup(vm)
        if b:
            age = (f"{b['umur_jam']:.0f} jam lalu" if (b.get("umur_jam") or 0) >= 1 else "< 1 jam lalu") if b.get("terbaru") else "belum ada"
            if b.get("masalah"):
                tags.append(f'<span class="tag warn" title="{E(" ".join(b["masalah"]))}">Backup: {E(age)} ⚠</span>')
            else:
                tags.append(f'<span class="tag ok" title="Backup Master · {E(b.get("nama", ""))}">Backup {E(age)}</span>')
    return tags


def backup_note(vm):
    """Kalimat untuk jendela konfirmasi Update aplikasi."""
    b = vm_backup(vm) if bm_ready() else None
    if not b:
        return ""
    if not b.get("terbaru"):
        return " Perhatian: Backup Master belum punya backup aplikasi ini."
    return f" Backup terakhir di Backup Master: {b['umur_jam']:.0f} jam lalu" + (" (bermasalah: " + " ".join(b["masalah"]) + ")." if b.get("masalah") else ".")


# ------------------------------------------------------- terminal web (dibatasi)
TERM_KEY = os.path.join(SSH_DIR, "terminal_ed25519")
TERM_LOG_DIR = os.path.join(BASE, "vmlogs", "terminal")
TERM_UNLOCK = {}      # hash token login -> (kedaluwarsa, admin yang login di terminal)
TERM_UNLOCK_TTL = 30 * 60
TERM_IDLE = 30 * 60
TERM_MAX_BUF = 1 << 20
TERMS = {}            # id sesi -> TermSession
TERMS_LOCK = threading.Lock()


def ensure_term_key():
    if not os.path.exists(TERM_KEY):
        os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wol-panel-terminal", "-f", TERM_KEY], check=True)
    with open(TERM_KEY + ".pub", encoding="utf-8") as f:
        return f.read().strip()


def tok_hash(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def term_unlocked(tok):
    """Nama admin yang membuka kunci terminal di sesi login ini, atau None."""
    exp, who = TERM_UNLOCK.get(tok_hash(tok), (0, None))
    if exp > time.time() and who in CFG["users"] and CFG["users"][who].get("role") == "admin":
        TERM_UNLOCK[tok_hash(tok)] = (time.time() + TERM_UNLOCK_TTL, who)  # diperpanjang selama dipakai
        return who
    TERM_UNLOCK.pop(tok_hash(tok), None)
    return None


class TermSession:
    def __init__(self, vm, user, tok):
        self.id = secrets.token_urlsafe(16)
        self.vm, self.user, self.owner = vm, user, tok_hash(tok)
        self.buf = bytearray()
        self.base = 0                     # posisi byte pertama di buf
        self.cond = threading.Condition()
        self.alive = True
        self.rc = None
        self.started = self.last = time.time()
        os.makedirs(TERM_LOG_DIR, exist_ok=True)
        self.log_path = os.path.join(TERM_LOG_DIR, f"{vm['id']}-{time.strftime('%Y%m%d-%H%M%S')}-{user}.log")
        self.log = open(self.log_path, "ab")
        self.log.write(f"# Terminal {vm['name']} ({vm['host']}) dibuka oleh {user} — {time.strftime('%Y-%m-%d %H:%M:%S')}\n".encode())
        import pty
        self.master, slave = pty.openpty()
        self.resize(30, 100)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": BASE}

        def child_setup():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        cmd = ["ssh", "-tt", "-i", TERM_KEY, "-p", str(int(vm.get("port", 22))),
               "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
               "-o", f"UserKnownHostsFile={os.path.join(SSH_DIR, 'known_hosts')}", "-o", "ConnectTimeout=8",
               "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR", f"{vm.get('user', 'root')}@{vm['host']}"]
        self.proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, env=env,
                                     preexec_fn=child_setup, close_fds=True)
        os.close(slave)
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                data = b""
            if not data:
                break
            self._append(data)
        self.rc = self.proc.wait()
        msg = "\r\n[panel] Sesi selesai." if self.rc in (0, None) else "\r\n[panel] Diputuskan." if getattr(self, "closed", False) else \
              f"\r\n[panel] Koneksi terputus (kode {self.rc}). Pastikan terminal sudah diizinkan di VM ini."
        self._append(msg.encode())
        with self.cond:
            self.alive = False
            self.cond.notify_all()
        TERM_UNLOCK.pop(self.owner, None)  # seperti konsol: sesi selesai = logout, buka lagi harus login
        try:
            self.log.write(f"\n# Ditutup — {time.strftime('%Y-%m-%d %H:%M:%S')}\n".encode())
            self.log.close()
        except Exception:
            pass
        try:
            os.close(self.master)
        except OSError:
            pass

    def _append(self, data):
        with self.cond:
            self.buf += data
            if len(self.buf) > TERM_MAX_BUF:
                cut = len(self.buf) - TERM_MAX_BUF
                del self.buf[:cut]
                self.base += cut
            self.cond.notify_all()
        try:
            self.log.write(data)
            self.log.flush()
        except Exception:
            pass

    def read(self, since, wait=20):
        end = time.time() + wait
        with self.cond:
            while self.alive and self.base + len(self.buf) <= since and time.time() < end:
                self.cond.wait(max(0.0, end - time.time()))
            start = max(since, self.base)
            data = bytes(self.buf[start - self.base:])
            return data, self.base + len(self.buf), self.alive

    def write(self, data):
        self.last = time.time()
        if self.alive:
            try:
                os.write(self.master, data)
            except OSError:
                pass

    def resize(self, rows, cols):
        try:
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", max(5, min(rows, 300)), max(20, min(cols, 500)), 0, 0))
        except OSError:
            pass

    def close(self):
        self.closed = True
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGHUP)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def term_reaper():
    while True:
        time.sleep(30)
        now = time.time()
        with TERMS_LOCK:
            items = list(TERMS.items())
        for sid, t in items:
            if t.alive and now - t.last > TERM_IDLE:
                t._append(b"\r\n[panel] Ditutup otomatis: tidak ada aktivitas 30 menit.")
                t.close()
            if not t.alive and now - t.last > 600:
                with TERMS_LOCK:
                    TERMS.pop(sid, None)


def vm_install_script(vm):
    with open(VM_TEMPLATE, encoding="utf-8") as f:
        helper = f.read()
    pub = ensure_ssh_key()
    term_pub = ensure_term_key() if vm.get("terminal") else ""
    panel_ip = local_ip_for(vm["host"])
    if "WOLEOF" in helper:
        raise ValueError("template vm-update.sh tidak valid")
    return f"""#!/bin/bash
# Pemasang akses update WOL Panel untuk VM "{vm['name']}". Jalankan sebagai root.
set -e
[ "$(id -u)" -eq 0 ] || {{ echo "Jalankan sebagai root: sudo -i lalu ulangi perintahnya."; exit 1; }}
PANEL_IP='{panel_ip}'
PUBKEY='{pub}'
TERM_PUBKEY='{term_pub}'

echo "==> Memasang /usr/local/sbin/wol-update"
cat > /usr/local/sbin/wol-update <<'WOLEOF'
{helper}
WOLEOF
chown root:root /usr/local/sbin/wol-update; chmod 755 /usr/local/sbin/wol-update

if [ ! -f /etc/wol-update.conf ] || ! grep -q '^APP_DIR="/' /etc/wol-update.conf; then
  APP=""
  for f in /var/www/*/deploy/update.sh /var/www/*/*/deploy/update.sh /root/wol-panel/deploy/update.sh; do
    [ -f "$f" ] && {{ APP="$(dirname "$(dirname "$f")")"; break; }}
  done
  echo "APP_DIR=\\"$APP\\"" > /etc/wol-update.conf
fi
. /etc/wol-update.conf
echo "    Folder aplikasi: ${{APP_DIR:-(tidak ditemukan — hanya update OS)}}"

echo "==> Memasang kunci SSH panel (hanya untuk wol-update, hanya dari $PANEL_IP)"
command -v sshd >/dev/null 2>&1 || {{ apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null; }}
install -d -m 700 /root/.ssh; touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
grep -v -e 'wol-panel-update$' -e 'wol-panel-terminal$' /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.tmp || true
echo "restrict,from=\\"$PANEL_IP\\",command=\\"/usr/local/sbin/wol-update\\" $PUBKEY wol-panel-update" >> /root/.ssh/authorized_keys.tmp
mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys

# Terminal web masuk sebagai user biasa (root lewat sudo -i). User: yang menjalankan sudo, atau user biasa pertama.
TU="${{SUDO_USER:-}}"
[ "$TU" = root ] && TU=""
[ -n "$TU" ] || TU="$(awk -F: '$3>=1000 && $3<60000 && $7 !~ /(nologin|false)$/ {{print $1; exit}}' /etc/passwd)"
[ -n "$TU" ] || TU=root
for f in /home/*/.ssh/authorized_keys; do [ -f "$f" ] && sed -i '/wol-panel-terminal$/d' "$f"; done
sed -i '/^TERM_USER=/d' /etc/wol-update.conf; echo "TERM_USER=\\"$TU\\"" >> /etc/wol-update.conf
if [ -n "$TERM_PUBKEY" ]; then
  TH="$(getent passwd "$TU" | cut -d: -f6)"
  install -d -m 700 -o "$TU" -g "$(id -gn "$TU")" "$TH/.ssh"
  touch "$TH/.ssh/authorized_keys"
  echo "from=\\"$PANEL_IP\\",no-agent-forwarding,no-port-forwarding,no-X11-forwarding $TERM_PUBKEY wol-panel-terminal" >> "$TH/.ssh/authorized_keys"
  chown "$TU":"$(id -gn "$TU")" "$TH/.ssh/authorized_keys"; chmod 600 "$TH/.ssh/authorized_keys"
  echo "==> Terminal web DIIZINKAN: masuk sebagai $TU (hanya dari $PANEL_IP)$([ "$TU" != root ] && echo ', root lewat sudo -i')"
else
  echo "==> Terminal web tidak diizinkan untuk VM ini"
fi

# Izin login root khusus IP panel bila sshd menolak root secara umum
sed -i '/^# >>> WOL Panel/,/^# <<< WOL Panel/d; /^# WOL Panel: root hanya/,+2d' /etc/ssh/sshd_config
if [ "$(sshd -T -C user=root,host=x,addr=203.0.113.1 2>/dev/null | awk '/^permitrootlogin/{{print $2}}')" = "no" ]; then
  MODE=forced-commands-only; [ -n "$TERM_PUBKEY" ] && [ "$TU" = root ] && MODE=prohibit-password
  printf '\\n# >>> WOL Panel (dikelola otomatis)\\nMatch Address %s\\n    PermitRootLogin %s\\n# <<< WOL Panel\\n' "$PANEL_IP" "$MODE" >> /etc/ssh/sshd_config
  echo "    sshd_config: root dari $PANEL_IP diizinkan ($MODE)"
fi
# OpenSSH 9.8+: IP panel jangan diblokir sementara (PerSourcePenalties) karena percobaan yang gagal
if sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
  mkdir -p /etc/ssh/sshd_config.d
  printf '# WOL Panel: IP panel tidak diblokir sementara oleh PerSourcePenalties\\nPerSourcePenaltyExemptList %s\\n' "$PANEL_IP" > /etc/ssh/sshd_config.d/wol-panel.conf
  echo "    sshd: IP panel $PANEL_IP dikecualikan dari blokir sementara"
fi
sshd -t || {{ echo "Konfigurasi sshd tidak valid, dibatalkan."; exit 1; }}
systemctl enable ssh >/dev/null 2>&1 || true
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true

/usr/local/sbin/wol-update status >/dev/null && echo "Berhasil. Kembali ke WOL Panel lalu klik Cek pada VM ini."
"""


def new_vm_token(vm_id):
    now = time.time()
    for t, (_, exp) in list(VM_TOKENS.items()):
        if exp < now:
            VM_TOKENS.pop(t, None)
    tok = secrets.token_urlsafe(24)
    VM_TOKENS[tok] = (vm_id, now + AGENT_TOKEN_TTL)
    return tok


def new_agent_token(dev_id):
    now = time.time()
    for t, (_, exp) in list(AGENT_TOKENS.items()):
        if exp < now:
            AGENT_TOKENS.pop(t, None)
    tok = secrets.token_urlsafe(24)
    AGENT_TOKENS[tok] = (dev_id, now + AGENT_TOKEN_TTL)
    return tok


def agent_script(dev):
    with open(AGENT_TEMPLATE, encoding="utf-8") as f:
        tpl = f.read()
    return (tpl.replace("__SECRET__", dev["agent_secret"])
               .replace("__PORT__", str(int(dev.get("agent_port", AGENT_PORT))))
               .replace("__PANEL_IP__", local_ip_for(dev["ip"]))
               .replace("__PANEL_PORT__", str(int(CFG.get("port", 8080)))))


BEAT_SEEN = {}         # nonce laporan agen -> waktu (tolak kiriman ulang)


def agent_beat(data, from_ip):
    """Laporan berkala agen v10+: perbarui IP/subnet bila komputer dapat IP baru dari DHCP. -> pesan singkat"""
    try:
        fp, ts, nonce, sig = (str(data[k]) for k in ("fp", "ts", "nonce", "sig"))
        ip = str(ipaddress.IPv4Address(str(data["ip"])))
        prefix = parse_prefix(str(data.get("prefix", "")))
        mac = normalize_mac(str(data["mac"])) if data.get("mac") else ""
        ver = int(data.get("version") or 0)
    except (KeyError, ValueError, TypeError):
        return "data tidak valid"
    now = time.time()
    if not ts.isdigit() or abs(now - int(ts)) > 300 or nonce in BEAT_SEEN:
        return "kedaluwarsa"
    if ip != from_ip:  # hanya IP pengirim yang boleh dilaporkan (cegah pemalsuan & NAT)
        return "IP pengirim berbeda"
    dev = next((d for d in CFG.get("devices", []) if d.get("agent_secret") and agent_fp(d["agent_secret"]) == fp), None)
    want = dev and hmac.new(dev["agent_secret"].encode(), f"beat|{ts}|{nonce}|{data['ip']}|{data.get('prefix')}|{data.get('mac')}|{data.get('version')}".encode(),
                            hashlib.sha256).hexdigest()
    if not dev or not hmac.compare_digest(want, sig):
        return "tidak dikenal"
    for k, t in list(BEAT_SEEN.items()):
        if now - t > 600:
            BEAT_SEEN.pop(k, None)
    BEAT_SEEN[nonce] = now
    with CFG_LOCK:
        changed = False
        if ver and dev.get("agent_version") != ver:
            dev["agent_version"] = ver
            changed = True
        old = dev.get("ip")
        if ip != old and (not mac or mac == dev["mac"]):  # kartu lain (mis. Wi-Fi) tidak mengganti IP untuk WOL
            net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
            if net != dev_network(dev):
                dev["broadcast"] = subnet_wol_addr(net, skip=dev)
            dev["ip"], dev["prefix"] = ip, prefix
            changed = True
            write_log("otomatis", "ip-berubah", f"{dev['id']}:{old} → {ip}", from_ip)
        if changed:
            save_config(CFG)
    return "ok"


# ------------------------------------------------------- tambah komputer lewat skrip
def join_active(kind):
    j = (CFG.get("joins") or {}).get(kind) or {}
    return j if j.get("tok") and j.get("exp", 0) > time.time() else None


def join_by_token(tok):
    """(jenis, perintah) yang tokennya cocok dan masih berlaku, atau (None, None)."""
    for kind in KINDS:
        j = join_active(kind)
        if j and hmac.compare_digest(j["tok"], tok):
            return kind, j
    return None, None


def panel_lan_ip():
    try:
        return local_ip_for("192.0.2.1")  # IP panel di jaringan sekolah (tidak ada paket yang dikirim)
    except OSError:
        return "IP-PANEL"


def join_script(panel_ip, tok):
    with open(JOIN_TEMPLATE, encoding="utf-8") as f:
        tpl = f.read()
    return (tpl.replace("__PANEL__", f"http://{panel_ip}:{int(CFG.get('port', 8080))}")
               .replace("__PANEL_IP__", panel_ip).replace("__TOKEN__", tok))


def register_pending(data, from_ip, kind="lab", join=None):
    """Data dari skrip di komputer client -> daftar tunggu. Mengembalikan (entri, pesan_error)."""
    try:
        mac = normalize_mac(str(data.get("mac", "")))
        ip = str(ipaddress.IPv4Address(str(data.get("ip", ""))))
        prefix = parse_prefix(str(data.get("prefix", "")))
    except (ValueError, TypeError):
        return None, "data jaringan tidak valid"
    host = re.sub(r"[^A-Za-z0-9._-]", "", str(data.get("host", "")))[:60] or ip
    old = next((p for p in CFG["pending"] if p["mac"] == mac), None)
    if not old and len(CFG["pending"]) >= PENDING_MAX:
        return None, "daftar tunggu di panel penuh, tambahkan/abaikan dulu yang ada"
    ent = {"mac": mac, "host": host, "ip": ip, "prefix": prefix, "adapter": str(data.get("adapter", ""))[:100],
           "wifi": bool(data.get("wifi")), "wol": bool(data.get("wol")), "fast": bool(data.get("fast")),
           "time": int(time.time()), "from": from_ip, "agent_secret": secrets.token_hex(32), "agent_port": AGENT_PORT,
           "kind": kind, "group": clean_group((join or {}).get("group") or KIND_GROUP[kind])}
    CFG["pending"] = [p for p in CFG["pending"] if p["mac"] != mac] + [ent]
    save_config(CFG)
    return ent, None


def subnet_wol_addr(net, skip=None, pool=None):
    """Alamat WOL tambahan (mis. IP ARP-broadcast di router) yang sudah dipakai komputer lain di subnet ini."""
    for d in (CFG.get("devices", []) if pool is None else pool):
        n = dev_network(d)
        if d is not skip and n == net and d.get("broadcast") and d["broadcast"] != str(net.broadcast_address):
            return d["broadcast"]
    return str(net.broadcast_address)


def approve_pending(ent, name=""):
    """Tambahkan komputer dari daftar tunggu; bila MAC sudah ada, perbarui IP/subnet/agennya. -> (perangkat, baru?)"""
    net = ipaddress.IPv4Network(f"{ent['ip']}/{ent['prefix']}", strict=False)
    upd = {"ip": ent["ip"], "prefix": ent["prefix"], "broadcast": subnet_wol_addr(net),
           "agent_secret": ent["agent_secret"], "agent_port": ent.get("agent_port", AGENT_PORT)}
    dev = next((d for d in CFG["devices"] if d["mac"] == ent["mac"]), None)
    if dev:
        dev.update(upd)
        dev.pop("agent_version", None)
        new = False
    else:
        name = (name or ent["host"]).strip()[:60] or ent["host"]
        base = slugify(name)[:28]
        did, i = base, 2
        while any(d["id"] == did for d in CFG["devices"]):
            did, i = f"{base}-{i}", i + 1
        dev = {"id": did, "name": name, "kind": dev_kind(ent), "group": clean_group(ent.get("group")), "mac": ent["mac"], "port": 9,
               "check_ports": [], "remote_url": DEFAULT_REMOTE, **upd}
        CFG["devices"].append(dev)
        new = True
    CFG["pending"] = [p for p in CFG["pending"] if p["mac"] != ent["mac"]]
    return dev, new


def vm_online_all():
    vms = list(CFG.get("vms", []))
    if not vms:
        return {}
    with ThreadPoolExecutor(max_workers=min(16, len(vms))) as ex:
        res = list(ex.map(lambda v: check_port(v["host"], int(v.get("port", 22))), vms))
    return {v["id"]: r for v, r in zip(vms, res)}


# ------------------------------------------------------- cari komputer beragen di jaringan
DISCOVERY = {}         # {"running", "start", "end", "nets", "scanned", "found": [...], "error"}
DISCOVERY_LOCK = threading.Lock()
DISCOVER_MAX_HOSTS = 4096


def agent_fp(secret):
    return hashlib.sha256(f"wol-fp|{secret}".encode()).hexdigest()[:16]


def default_scan_nets(kind=None):
    nets = []
    for d in list(CFG.get("devices", [])) + list(CFG.get("pending", [])):
        if kind and dev_kind(d) != kind:
            continue
        n = dev_network(d) if "id" in d else ipaddress.IPv4Network(f"{d['ip']}/{d['prefix']}", strict=False)
        if n and str(n) not in nets:
            nets.append(str(n))
    if not nets:
        try:
            nets.append(str(ipaddress.IPv4Network(f"{panel_lan_ip()}/24", strict=False)))
        except ValueError:
            pass
    return nets


def parse_scan_nets(text):
    """'192.168.120.0/23, 192.168.10.0/24' -> daftar jaringan privat (maks. 4096 host)."""
    nets, total = [], 0
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        n = ipaddress.IPv4Network(part if "/" in part else part + "/24", strict=False)
        if not n.is_private or n.prefixlen < 16:
            raise ValueError(f"{part}: hanya jaringan lokal, minimal /16")
        total += max(n.num_addresses - 2, 1)
        nets.append(n)
    if not nets:
        raise ValueError("isi minimal satu subnet")
    if total > DISCOVER_MAX_HOSTS:
        raise ValueError(f"terlalu luas ({total} host); maksimal {DISCOVER_MAX_HOSTS} host sekali cari")
    return nets


def port_open(ip, port, timeout=0.6):
    try:
        socket.create_connection((ip, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def agent_hello(ip):
    """(data /hello, status): status 'ok', 'old' (agen <6, hanya /ping), 'foreign' (agen menolak IP panel), atau None."""
    try:
        with NO_PROXY.open(f"http://{ip}:{AGENT_PORT}/hello", timeout=4) as r:
            return json.loads(r.read().decode("utf-8-sig")), "ok"
    except urllib.error.HTTPError as e:
        if e.code == 403:
            return None, "foreign"
        if e.code == 404:
            return None, "old"
    except Exception:
        pass
    return None, None


def classify_found(ip, hello, how):
    devs = list(CFG.get("devices", []))
    pend = list(CFG.get("pending", []))
    r = {"ip": ip, "how": how}
    if hello:
        r.update({k: clean_text(hello.get(k)) for k in ("host", "mac", "fp")})
        r["version"] = int(hello.get("version") or 0)
        try:
            r["mac"] = normalize_mac(r["mac"]) if r["mac"] else ""
            r["prefix"] = int(hello.get("prefix") or 0) if 8 <= int(hello.get("prefix") or 0) <= 30 else 24
        except ValueError:
            r["mac"], r["prefix"] = "", 24
        dev = next((d for d in devs if d.get("agent_secret") and agent_fp(d["agent_secret"]) == r["fp"]), None)
        if dev:
            r.update(dev_id=dev["id"], dev_name=dev["name"], old_ip=dev.get("ip", ""),
                     status="known" if dev.get("ip") == ip else "ipchange")
            return r
        p = next((p for p in pend if agent_fp(p["agent_secret"]) == r["fp"]), None)
        if p:
            r.update(status="pending", pend_mac=p["mac"])
            return r
        dev = next((d for d in devs if r["mac"] and d["mac"] == r["mac"]), None)
        if dev:  # komputer sudah ada, tapi agennya memakai kunci lain
            r.update(status="nokey", dev_id=dev["id"], dev_name=dev["name"], old_ip=dev.get("ip", ""))
            return r
        r["status"] = "new" if r["mac"] else "nomac"
        return r
    dev = next((d for d in devs if d.get("ip") == ip), None)
    r["host"], r["mac"], r["prefix"] = "", "", None
    if dev:
        r.update(status="known", dev_id=dev["id"], dev_name=dev["name"], old_ip=ip)
    else:
        r["status"] = how  # 'old' / 'foreign'
    return r


def run_discovery(nets, user):
    hosts = [str(h) for n in nets for h in (n.hosts() if n.num_addresses > 2 else [n.network_address])]
    with DISCOVERY_LOCK:
        DISCOVERY.update(running=True, start=int(time.time()), end=None, nets=[str(n) for n in nets],
                         scanned=0, total=len(hosts), found=[], error=None, by=user)
    try:
        with ThreadPoolExecutor(max_workers=128) as ex:
            opened = [h for h, ok in zip(hosts, ex.map(lambda h: port_open(h, AGENT_PORT), hosts)) if ok]
        DISCOVERY["scanned"] = len(hosts)
        with ThreadPoolExecutor(max_workers=16) as ex:
            hellos = list(ex.map(agent_hello, opened))
        found = [classify_found(ip, h, how) for ip, (h, how) in zip(opened, hellos) if how]
        order = {"ipchange": 0, "new": 1, "pending": 2, "nokey": 3, "old": 4, "foreign": 5, "nomac": 6, "known": 7}
        found.sort(key=lambda r: (order.get(r["status"], 9), ipaddress.IPv4Address(r["ip"])))
        DISCOVERY["found"] = found
    except Exception as e:
        DISCOVERY["error"] = str(e)
    finally:
        DISCOVERY.update(running=False, end=int(time.time()))
    write_log(user, "cari-jaringan", f"{len(DISCOVERY.get('found', []))} agen di {', '.join(DISCOVERY['nets'])}", "-")


# ------------------------------------------------------- wallpaper
WP_DIR = os.path.join(BASE, "wallpapers")
WP_MAX = 16 * 1024 * 1024
WP_STYLES = (("fill", "Isi layar (dipotong)"), ("fit", "Pas (ada tepi)"), ("stretch", "Regangkan"),
             ("center", "Tengah"), ("tile", "Ubin"), ("span", "Bentang (banyak layar)"))
WP_MIN_AGENT = 7
WP_JOB = {}          # {"running", "start", "end", "by", "what", "results": {dev_id: {"ok", "msg"}}}


def image_info(data):
    """(ekstensi, lebar, tinggi) untuk JPG/PNG, atau None bila bukan gambar yang didukung."""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) > 24:
        w, h = struct.unpack(">II", data[16:24])
        return "png", w, h
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            m = data[i + 1]
            if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return "jpg", w, h
            if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
                i += 2
                continue
            i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
        return "jpg", 0, 0
    return None


def wp_path(w):
    return os.path.join(WP_DIR, f"{w['id']}.{w['ext']}")


WP_CHECK_MIN = 10    # cek wallpaper yang diganti setiap 10 menit
WP_CHECK_AGENT = 8   # agen mulai versi ini bisa melaporkan wallpaper yang sedang dipakai
WP_LAST_CHECK = [0]


def wp_send(d, src, style, lock, user):
    """Pasang wallpaper di satu komputer. -> {"ok", "msg"}; bila berhasil, dicatat sebagai wallpaper yang disetujui."""
    img = None if src == "default" else next((w for w in CFG.get("wallpapers", []) if w["id"] == src), None)
    if src != "default" and not img:
        return {"ok": False, "msg": "gambar sudah dihapus dari pustaka"}
    if not d.get("agent_secret") or not d.get("ip"):
        return {"ok": False, "msg": "belum ada agen"}
    payload = {"action": "wallpaper", "mode": "image" if img else "default", "style": style, "lock": bool(lock)}
    if img:
        try:
            panel = local_ip_for(d["ip"])
        except OSError:
            return {"ok": False, "msg": "IP komputer tidak bisa dijangkau"}
        payload.update(url=f"http://{panel}:{int(CFG.get('port', 8080))}/wp/{img['id']}.{img['ext']}", sha256=img["id"], ext=img["ext"])
    try:
        r = agent_cmd(d, user, payload, timeout=150)
        res = {"ok": bool(r.get("ok")), "msg": clean_text(r.get("msg")) or "-"}
    except (AgentOld, urllib.error.HTTPError) as e:
        if isinstance(e, AgentOld) or getattr(e, "code", 0) == 400:
            return {"ok": False, "msg": f"agen versi lama, klik Perbarui agen (perlu versi {WP_MIN_AGENT})"}
        return {"ok": False, "msg": agent_error(e)}
    except Exception as e:
        return {"ok": False, "msg": agent_error(e)}
    if res["ok"]:
        with CFG_LOCK:
            d["wallpaper"] = {"src": src, "name": img["name"] if img else "Bawaan Windows", "style": style, "lock": bool(lock),
                              "time": int(time.time()), "by": user}
            d.pop("wp_check", None)
            d.pop("wp_accept", None)
            save_config(CFG)
    return res


def wp_check(d):
    """Bandingkan wallpaper tiap profil dengan yang disetujui. Menyimpan hasil di d["wp_check"]; True bila tidak sesuai."""
    want = d.get("wallpaper")
    if not want or not d.get("agent_secret"):
        return False
    try:
        r = agent_cmd(d, "panel", {"action": "wpstatus"}, timeout=60)
    except (AgentOld, urllib.error.HTTPError):
        set_agent_version(d, min(int(d.get("agent_version") or WP_CHECK_AGENT - 1), WP_CHECK_AGENT - 1))
        return False
    except Exception:
        return False  # komputer mati: coba lagi nanti
    expect = want["src"] if want["src"] != "default" else str(r.get("default_sha256") or "")
    bad = [{"user": clean_text(p.get("user")), "file": os.path.basename(clean_text(p.get("path")).replace("\\", "/")) or "(kosong)",
            "online": bool(p.get("online"))}
           for p in r.get("profiles") or [] if str(p.get("sha256") or "").lower() != expect.lower()]
    sig = hashlib.sha256(json.dumps(sorted((b["user"], b["file"]) for b in bad)).encode()).hexdigest()[:16] if bad else ""
    with CFG_LOCK:
        d["wp_check"] = {"time": int(time.time()), "bad": bad, "sig": sig, "unlocked": want.get("lock") and not r.get("locked")}
        save_config(CFG)
    return wp_flagged(d)


def wp_flagged(d):
    c = d.get("wp_check") or {}
    return bool(d.get("wallpaper") and c.get("bad") and c.get("sig") != d.get("wp_accept"))


def wp_check_all(force=False):
    if not force and time.time() - WP_LAST_CHECK[0] < WP_CHECK_MIN * 60:
        return
    WP_LAST_CHECK[0] = time.time()
    devs = [d for d in list(CFG.get("devices", [])) if d.get("wallpaper") and d.get("agent_secret") and d.get("ip")
            and int(d.get("agent_version") or WP_CHECK_AGENT) >= WP_CHECK_AGENT]
    if not devs:
        return
    with ThreadPoolExecutor(max_workers=8) as ex:
        flags = list(ex.map(wp_check, devs))
    for d, bad in zip(devs, flags):
        if bad and CFG.get("wp_auto_restore"):
            w = d["wallpaper"]
            res = wp_send(d, w["src"], w["style"], w["lock"], "otomatis")
            write_log("otomatis", "wallpaper-dikembalikan" if res["ok"] else "wallpaper-gagal-dikembalikan", f"{d['id']}: {res['msg']}", "-")


def apply_wallpaper(devs, src, style, lock, user):
    """Kirim perintah wallpaper ke banyak komputer sekaligus (latar belakang)."""
    img = None if src == "default" else next((w for w in CFG.get("wallpapers", []) if w["id"] == src), None)
    WP_JOB.update(running=True, start=int(time.time()), end=None, by=user, results={},
                  what=("Bawaan Windows" if not img else img["name"]) + f" · {dict(WP_STYLES).get(style, style)}" + (" · dikunci" if lock else ""))
    try:
        with ThreadPoolExecutor(max_workers=8) as ex:
            for d, res in zip(devs, ex.map(lambda d: wp_send(d, src, style, lock, user), devs)):
                WP_JOB["results"][d["id"]] = res
    finally:
        WP_JOB.update(running=False, end=int(time.time()))
        ok = sum(1 for r in WP_JOB["results"].values() if r["ok"])
        write_log(user, "wallpaper", f"{WP_JOB['what']} → {ok}/{len(devs)} komputer", "-")


def parse_multipart(ctype, body):
    """Isian & file dari multipart/form-data (tanpa modul cgi). -> (form, files{name: (filename, bytes)})"""
    from email.parser import BytesParser
    from email.policy import default as email_default
    msg = BytesParser(policy=email_default).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    form, files = {}, {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        if part.get_filename() is not None:
            files[name] = (part.get_filename(), data)
        else:
            form[name] = data.decode("utf-8", "replace")
    return form, files


STATUS_CACHE = {}    # (id, ip) -> (waktu, hasil): dipakai bersama semua penonton Beranda
STATUS_TTL = 4       # detik
STATUS_LOCK = threading.Lock()
STATUS_KEYLOCK = {}  # satu pengecekan per komputer pada satu waktu; penonton lain menunggu hasilnya


def is_online_cached(dev):
    key = (dev["id"], dev.get("ip"))
    with STATUS_LOCK:
        klock = STATUS_KEYLOCK.setdefault(key, threading.Lock())
    with klock:
        hit = STATUS_CACHE.get(key)
        if hit and time.time() - hit[0] < STATUS_TTL:
            return hit[1]
        res = is_online(dev)
        STATUS_CACHE[key] = (time.time(), res)
        return res


def all_status(devs=None):
    devs = list(CFG.get("devices", []) if devs is None else devs)
    if not devs:
        return {}
    with ThreadPoolExecutor(max_workers=min(16, len(devs))) as ex:
        res = list(ex.map(is_online_cached, devs))
    return {d["id"]: r for d, r in zip(devs, res)}


def write_log(user, action, target, ip):
    clean = lambda v: BAD_CHARS.sub("", re.sub(r"[\t\r\n]+", " ", str(v)))
    line = "\t".join([time.strftime('%Y-%m-%d %H:%M:%S'), clean(user), clean(action), clean(target), clean(ip)]) + "\n"
    with LOG_LOCK, open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)


def read_log(n=15):
    try:
        with open(LOG_PATH, encoding="utf-8") as f:
            lines = f.readlines()[-n:]
    except FileNotFoundError:
        return []
    return [l.rstrip("\n").split("\t") for l in reversed(lines)]


# ------------------------------------------------------------- validasi
def build_device(form, others):
    """Membuat data perangkat dari isian form. Mengembalikan (device, pesan_error)."""
    name = form.get("name", "").strip()
    if not name or len(name) > 60:
        return None, "Nama komputer wajib diisi (maks. 60 karakter)."
    did = form.get("id", "").strip().lower() or slugify(name)
    if not ID_RE.match(did):
        return None, "ID hanya boleh huruf kecil, angka, dan tanda minus (maks. 32 karakter)."
    if any(d["id"] == did for d in others):
        return None, f"ID '{did}' sudah dipakai komputer lain."
    try:
        mac = normalize_mac(form.get("mac", ""))
    except ValueError:
        return None, "MAC address tidak valid. Contoh: 3C:7C:3F:12:34:56"
    ip = form.get("ip", "").strip()
    if ip:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return None, "IP komputer tidak valid."
    try:
        prefix = parse_prefix(form.get("subnet", ""))
    except ValueError:
        return None, "Subnet tidak valid. Contoh: 24 atau 255.255.255.0 (boleh 8–30)."
    bc = form.get("broadcast", "").strip()
    if not bc:  # ikut Alamat WOL tambahan komputer lain di subnet yang sama (mis. ARP-broadcast router)
        bc = subnet_wol_addr(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False), pool=others) if ip else "255.255.255.255"
    try:
        ipaddress.IPv4Address(bc)
    except ValueError:
        return None, "Alamat broadcast tidak valid."
    try:
        port = int(form.get("port") or 9)
        checks = [int(p) for p in re.split(r"[,\s]+", form.get("check_ports", "")) if p]
        if not 1 <= port <= 65535 or any(not 1 <= p <= 65535 for p in checks):
            raise ValueError
    except ValueError:
        return None, "Nomor port harus angka 1–65535."
    remote = form.get("remote_url", "").strip() or DEFAULT_REMOTE
    if not re.match(r"^https?://[^\s\"'<>]+$", remote) or len(remote) > 300:
        return None, "Link remote harus diawali http:// atau https://"
    kind = next((k for k in (form.get("set_kind"), form.get("kind")) if k in KINDS), "desktop")
    return {"id": did, "name": name, "kind": kind, "group": clean_group(form.get("group") or KIND_GROUP[kind]), "mac": mac, "ip": ip, "prefix": prefix, "broadcast": bc,
            "port": port, "check_ports": checks, "remote_url": remote}, None


# ------------------------------------------------------------------ sesi
def _sign(data):
    return hmac.new(CFG["secret"].encode(), data.encode(), hashlib.sha256).hexdigest()


def make_session(user):
    exp = int(time.time() + int(CFG.get("session_hours", 12)) * 3600)
    sv = CFG["users"][user].get("sv", 0)
    raw = f"{user}|{exp}|{sv}|{secrets.token_hex(8)}"
    return base64.urlsafe_b64encode(f"{raw}|{_sign(raw)}".encode()).decode()


def verify_session(token):
    try:
        user, exp, sv, nonce, sig = base64.urlsafe_b64decode(token.encode()).decode().split("|")
        raw = f"{user}|{exp}|{sv}|{nonce}"
        u = CFG["users"].get(user)
        if u and hmac.compare_digest(sig, _sign(raw)) and int(exp) > time.time() and int(sv) == u.get("sv", 0):
            return user
    except Exception:
        pass
    return None


def csrf_for(token):
    return _sign("csrf|" + token)[:32]


# ------------------------------------------------------------------ HTML
E = html.escape

CSS = """
:root{color-scheme:light dark;
--bg:#f3f5f7;--card:#fff;--field:#fff;--fg:#17202a;--mut:#56616d;--faint:#8a95a1;--line:#e1e6eb;--line2:#cfd6dd;
--acc:#1f6feb;--acc-soft:#e9f1fe;--ok:#1a7f37;--ok-soft:#e7f5ea;--off:#7d8791;--off-soft:#eef1f4;
--warn:#8a5d00;--warn-soft:#fff3d1;--err:#c62430;--err-soft:#fdecee;--ring:rgba(31,111,235,.35);--shadow:0 1px 2px rgba(16,24,40,.06)}
@media (prefers-color-scheme:dark){:root{
--bg:#0e1319;--card:#161d25;--field:#10161d;--fg:#e6edf3;--mut:#a0acb8;--faint:#6f7b87;--line:#28313b;--line2:#36404b;
--acc:#4493f8;--acc-soft:#132438;--ok:#3fb950;--ok-soft:#11261a;--off:#7d8791;--off-soft:#1c242d;
--warn:#d9a227;--warn-soft:#2a2210;--err:#f85149;--err-soft:#2c1517;--ring:rgba(68,147,248,.45);--shadow:none}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--acc)}
.wrap{max-width:760px;margin:0 auto;padding:16px 16px 48px}
.mono{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:.92em}
.mut{color:var(--mut)}.small{font-size:13px}
h1,h2,h3{margin:0;line-height:1.3}h2{font-size:16px}h3{font-size:15px}
svg.i{width:18px;height:18px;flex:none;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}

/* header */
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:6px 0 16px}
.brand{display:flex;align-items:center;gap:10px;text-decoration:none;color:var(--fg)}
.logo{width:34px;height:34px;border-radius:10px;background:var(--acc);color:#fff;display:grid;place-items:center}
.brand b{font-size:17px}.brand small{display:block;color:var(--mut);font-size:12px;font-weight:400}
.brand .bname{color:var(--fg);text-decoration:none;display:block}
.brand .who{display:block;color:var(--mut);font-size:12px;text-decoration:none}.brand .who:hover,.brand .who[aria-current]{color:var(--acc);text-decoration:underline}
.nav{display:flex;gap:2px;align-items:center;flex-wrap:wrap}
.nav a{color:var(--mut);text-decoration:none;padding:8px 9px;border-radius:8px;font-weight:500}
.nav a:hover{color:var(--fg);background:var(--off-soft)}
.nav a[aria-current=page]{color:var(--fg);background:var(--card);box-shadow:inset 0 0 0 1px var(--line)}
.nav form{margin:0}
@media (max-width:640px){.top{flex-wrap:nowrap;flex-direction:column;align-items:stretch;gap:4px;padding:0 0 8px}
.top{position:relative}.nav{display:grid;grid-template-columns:repeat(auto-fit,minmax(72px,1fr));gap:4px}.nav a{padding:9px 4px;font-size:14px}
.nav a{text-align:center;background:var(--off-soft)}.nav form{position:absolute;top:0;right:0}}
@media (max-width:379px){.nav a{font-size:13px;padding:9px 2px}}
@media (pointer:coarse){.nav a,.tabs a{min-height:44px;display:flex;align-items:center;justify-content:center}
input,select{height:44px}
details.more summary{min-height:44px}}

/* card & layout */
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:12px;box-shadow:var(--shadow)}
.card>h2{margin-bottom:12px}
.sec-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:22px 0 10px;flex-wrap:wrap}
.sec-head:first-child{margin-top:4px}
.sec-head h2{font-size:15px;color:var(--mut);font-weight:600}

/* buttons */
.btn{font:inherit;font-weight:600;font-size:14px;display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:40px;
padding:0 16px;border-radius:9px;border:1px solid var(--line2);background:var(--card);color:var(--fg);cursor:pointer;text-decoration:none;white-space:nowrap}
.btn:hover{background:var(--off-soft)}
.btn.primary{background:var(--acc);border-color:var(--acc);color:#fff}.btn.primary:hover{filter:brightness(1.08)}
.btn.danger{color:var(--err);border-color:var(--line2)}.btn.danger:hover{background:var(--err-soft);border-color:var(--err)}
.btn.danger-solid{background:var(--err);border-color:var(--err);color:#fff}
.btn.quiet{border-color:transparent;background:transparent;color:var(--mut);padding:0 10px}
.btn.quiet:hover{color:var(--fg);background:var(--off-soft)}
.btn.quiet.danger{color:var(--err)}.btn.quiet.danger:hover{background:var(--err-soft)}
.btn.sm{min-height:34px;padding:0 12px;font-size:13px}
.btn:disabled,.btn[aria-disabled=true]{opacity:.55;cursor:default;filter:none}
.btn:focus-visible,.nav a:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:none;box-shadow:0 0 0 3px var(--ring)}
@media (pointer:coarse){.btn{min-height:44px}.btn.sm{min-height:40px}}
.spin{width:14px;height:14px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:sp .8s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.spin,.pill.wait .dot{animation:none}}
.acts{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.acts form{margin:0}

/* status pill */
.pill{display:inline-flex;align-items:center;gap:7px;font-size:13px;font-weight:600;padding:3px 10px 3px 8px;border-radius:99px;
background:var(--off-soft);color:var(--mut);white-space:nowrap}
.pill .dot{width:8px;height:8px;border-radius:50%;background:var(--off)}
.pill.on{background:var(--ok-soft);color:var(--ok)}.pill.on .dot{background:var(--ok)}
.pill.wait{background:var(--warn-soft);color:var(--warn)}.pill.wait .dot{background:var(--warn);animation:pulse 1.2s ease-in-out infinite}
.pill.bad{background:var(--err-soft);color:var(--err)}.pill.bad .dot{background:var(--err)}
@keyframes pulse{50%{opacity:.3}}
.tag{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:99px;background:var(--off-soft);color:var(--mut);vertical-align:2px}
.tag.ok{background:var(--ok-soft);color:var(--ok)}.tag.acc{background:var(--acc-soft);color:var(--acc)}
.tag.warn{background:var(--warn-soft);color:var(--warn)}.tag.bad{background:var(--err-soft);color:var(--err)}
a.tag{text-decoration:none}
.search{margin:0 0 12px}.search input{margin:0}
.group+.group{margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.dgrp+.dgrp{border-top:1px solid var(--line)}.dgrp summary{display:flex;align-items:center;gap:6px 12px;flex-wrap:wrap;cursor:pointer;padding:12px 0;list-style:none}
.dgrp summary::-webkit-details-marker{display:none}.dgrp summary::before{content:"▸";color:var(--mut);width:12px}
.dgrp[open] summary::before{content:"▾"}.dgrp>.list{margin:0 0 10px 18px}
.group-head{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:baseline;margin-bottom:6px}
.logview{background:#0d1117;color:#d1d9e0;font:12px/1.5 ui-monospace,Consolas,monospace;padding:10px 12px;border-radius:9px;max-height:70vh;overflow:auto;white-space:pre-wrap;word-break:break-word}
.logview .le{color:#ff9b93;background:rgba(248,81,73,.12)}
pre.log{background:#0d1117;color:#d1d9e0;font:12px/1.5 ui-monospace,Consolas,monospace;padding:12px;border-radius:9px;
max-height:340px;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:0}
.joblog{margin:0}
.scrgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px;margin-bottom:18px}
.scr{all:unset;cursor:pointer;display:grid;gap:6px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:8px;box-shadow:var(--shadow)}
.scr:focus-visible{outline:2px solid var(--acc);outline-offset:2px}.scr:hover{border-color:var(--acc)}
.scr-img{position:relative;display:grid;place-items:center;aspect-ratio:16/9;background:var(--off-soft);border-radius:8px;overflow:hidden}
.scr-img img{width:100%;height:100%;object-fit:contain;background:#000}.scr-img img[hidden]{display:none}
.scr-st{position:absolute;font-size:13px;color:var(--mut);text-align:center;padding:0 10px}.scr-img img:not([hidden])+.scr-st:empty{display:none}
.scr-cap{display:flex;justify-content:space-between;gap:8px;font-size:14px;min-width:0}.scr-cap .scr-u{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scr[data-state=mati]{opacity:.55}.scr[data-flag="1"]{border-color:var(--err);box-shadow:0 0 0 2px var(--err-soft)}
.scr-act{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-height:1.2em}
.scr-meta{display:flex;gap:6px;flex-wrap:wrap}.scr-meta .tag:empty,.scrbig-act .tag:empty{display:none}
.scr-flag{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%}
.instup{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:10px}.instup .bar{display:none;flex:1 1 100%}
.instup.busy .bar{display:block}.instup.busy label.btn{pointer-events:none;opacity:.5}.instup[data-err="1"] .up-txt{color:var(--err)}
.bar{display:inline-block;height:6px;width:90px;border-radius:3px;background:var(--line);overflow:hidden;vertical-align:middle}
.bar i{display:block;height:100%;width:0;background:var(--acc);transition:width .3s}
.inst-edit{display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin-top:8px}.inst-edit label{margin:0;flex:1 1 220px;font-size:13px}
.inst-edit label.sm-in{flex:0 0 auto}.inst-edit .unit{display:flex;gap:4px;align-items:center}.inst-edit input[type=number]{width:72px}.inst-edit .unit{margin-top:6px}.inst-edit .unit input{margin-top:0}
.inst-pick{display:grid;gap:4px}.ijob{border-top:1px solid var(--line);padding:10px 0}.ijob:first-child{border-top:0}
.ijob summary{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;cursor:pointer;list-style:none}
.ijob summary::-webkit-details-marker{display:none}.ijob-h{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}.ijob-c{display:flex;gap:4px;flex-wrap:wrap}
.ijob-rows{margin-top:8px;display:grid;gap:4px}.irow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:14px}
.ijob-acts{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}.ijob-acts:empty{display:none}
.scrbig-act{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:-2px 0 8px;font-size:14px}.scrsum{display:flex;gap:6px;margin:0 0 12px}
.scrbig{width:min(1200px,96vw);max-width:none;padding:12px;border:1px solid var(--line);border-radius:14px;background:var(--card);color:var(--fg)}
.scrbig::backdrop{background:rgba(0,0,0,.6)}.scrbig-head{display:flex;align-items:center;gap:12px;margin-bottom:8px}.scrbig-head h2{margin:0;font-size:17px}
.scrbig-head .btn{margin-left:auto}.scrbig .scr-img{aspect-ratio:auto;min-height:40vh}.scrbig .scr-img img{max-height:80vh}
.rmode{gap:6px;flex-wrap:nowrap}.rmode select{width:auto;padding:6px 8px;font-size:13px}
.perf{border:1px solid var(--line);border-radius:10px;padding:10px 12px;display:grid;gap:8px}.perf.stale{opacity:.6}
.meters{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
@media (max-width:640px){.meters{grid-template-columns:repeat(2,minmax(0,1fr))}}
.meter .mtop{display:flex;justify-content:space-between;font-size:13px}.meter .bar{height:6px;border-radius:3px;background:var(--off-soft);overflow:hidden;margin:4px 0 3px}
.meter .bar i{display:block;height:100%;background:var(--ok);border-radius:3px}.meter.warn .bar i{background:var(--warn)}.meter.bad .bar i{background:var(--err)}
.meter.bad b{color:var(--err)}.meter .small{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sparkbox .sparks{position:relative;height:40px;border-bottom:1px solid var(--line)}.sparkbox .spark{position:absolute;inset:0;width:100%;height:38px}
.sparkleg{display:flex;gap:12px;margin-top:4px}.sparkleg i{display:inline-block;width:8px;height:3px;border-radius:2px;margin-right:4px;vertical-align:middle}
details.menu{position:relative}details.menu summary{list-style:none}details.menu summary::-webkit-details-marker{display:none}
.menu-pop{position:absolute;right:0;top:calc(100% + 4px);z-index:5;min-width:190px;background:var(--card);border:1px solid var(--line);
border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.12);padding:6px;display:grid;gap:2px}
.menu-pop form{margin:0}.menu-pop .btn{width:100%;justify-content:flex-start}
@media (max-width:520px){.vm .dev-acts{display:grid;grid-template-columns:1fr 1fr;gap:8px}.vm .dev-acts>*{flex:none}}
.inline{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end}.inline label{margin:0;flex:1 1 200px}

/* device card */
.dev{display:grid;gap:14px}
.pw{justify-items:center;text-align:center;gap:10px;padding:22px 18px}
.pw h2{font-size:18px;margin:0}
.pw form,.pw .pwr-on{display:grid;justify-items:center;gap:26px;margin:16px 0 4px}
.pw .a-stop,.pw .pwr-on{display:none}
.pw[data-state=on] .a-stop,.pw[data-state=on] .pwr-on{display:grid}
.pwr{width:150px;height:150px;border-radius:50%;border:2px solid var(--line);background:var(--card);color:var(--mut);
 display:grid;place-items:center;cursor:pointer;box-shadow:0 0 0 10px var(--off-soft),var(--shadow);
 transition:background .2s,color .2s,box-shadow .2s,transform .1s;-webkit-tap-highlight-color:transparent}
.pwr svg{width:64px;height:64px;stroke-width:2.2}
button.pwr:hover{color:var(--acc);border-color:var(--acc)}
button.pwr:active{transform:scale(.96)}
button.pwr:focus-visible{outline:3px solid var(--acc);outline-offset:6px}
.pw[data-state=on] .pwr{background:var(--ok);border-color:var(--ok);color:#fff;box-shadow:0 0 0 10px var(--ok-soft),var(--shadow)}
.pw[data-state=on] button.pwr:hover{background:var(--err);border-color:var(--err)}
.pw[data-state=wake] .pwr,.pw[data-state=stop] .pwr{background:var(--warn);border-color:var(--warn);color:#fff;cursor:wait;
 animation:pwr-pulse 1.4s ease-in-out infinite}
@keyframes pwr-pulse{0%,100%{box-shadow:0 0 0 10px var(--warn-soft)}50%{box-shadow:0 0 0 20px var(--warn-soft)}}
@media (prefers-reduced-motion:reduce){.pw .pwr{animation:none!important}}
.pwr-t{font-size:13px;color:var(--mut);font-weight:600}
.pw[data-state=wake] .pwr-t,.pw[data-state=stop] .pwr-t,.pw[data-state=checking] .pwr-t{visibility:hidden}
.pw .a-remote{margin-top:4px}
.pw[data-state=on] .a-remote{background:var(--acc);border-color:var(--acc);color:#fff}
.devgrid:has(> .pw:only-child){grid-template-columns:minmax(0,420px);justify-content:center}
.adm{display:flex;gap:14px;margin-top:6px}.adm form{margin:0}
.lnk{background:none;border:0;padding:2px 0;font:inherit;font-size:13px;font-weight:600;color:var(--acc);cursor:pointer;text-decoration:none}
.lnk:hover{text-decoration:underline}.lnk:disabled{color:var(--mut);cursor:wait}
.wp-mon{display:flex;gap:8px;align-items:center;flex-wrap:wrap;border-top:1px solid var(--line);margin-top:10px;padding-top:10px}
.wp-mon>span{flex:1 1 220px}.wp-mon form{margin:0}
.wp-step{border-top:1px solid var(--line);padding:14px 0 4px}.wp-step:first-of-type{border-top:0;padding-top:4px}
.wp-step h3{display:flex;align-items:center;gap:8px;font-size:15px;margin:0 0 10px}
.wp-step h3>span{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:var(--acc);color:#fff;font-size:12px}
.wp-step h3 .lnk{margin-left:auto}
.wp-opts{display:grid;grid-template-columns:minmax(0,260px) 1fr;gap:12px 20px;align-items:start}@media(max-width:560px){.wp-opts{grid-template-columns:1fr}}
.wp-grp{border:0;padding:0;margin:0 0 10px}.wp-grp legend{font-size:13px;font-weight:600;margin-bottom:6px;display:flex;gap:10px;align-items:center}
.wp-devs{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:2px 16px}
.wp-dev{margin:0;padding:4px 0}.wp-dev.off{opacity:.7}.wp-dev span{display:flex;flex-wrap:wrap;gap:0 8px;align-items:baseline}
.wp-foot{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line);padding-top:14px;margin-top:6px}
.wp-foot p{margin:0}
.wp-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px}
.wp-tile .wp-del{position:absolute;top:6px;right:6px;width:28px;height:28px;border-radius:50%;border:0;background:rgba(0,0,0,.55);color:#fff;
 font-size:18px;line-height:1;cursor:pointer;opacity:0;transition:opacity .15s}
.wp-tile:hover .wp-del,.wp-tile .wp-del:focus-visible{opacity:1}@media (hover:none){.wp-tile .wp-del{opacity:.85}}
.wp-tile input:checked+.wp-thumb::after{content:"✓";position:absolute;top:6px;left:6px;width:24px;height:24px;border-radius:50%;
 background:var(--acc);color:#fff;display:grid;place-items:center;font-size:14px;font-weight:700}
.wp-thumb{position:relative;width:100%;min-width:0;overflow:hidden;box-sizing:border-box}
.wp-add .wp-thumb{border-style:dashed;background:transparent;color:var(--acc);font-weight:600;gap:2px}
.wp-add .plus{font-size:28px;line-height:1}.wp-add:hover .wp-thumb{background:var(--off-soft)}
.wp-tile{display:grid;gap:6px;margin:0;cursor:pointer;position:relative;min-width:0}.wp-tile input{position:absolute;top:8px;left:8px;width:1px;height:1px;opacity:0;pointer-events:none}
.wp-thumb{display:grid;place-items:center;aspect-ratio:16/10;border-radius:10px;background:var(--off-soft) center/cover no-repeat;
 border:2px solid var(--line);color:var(--mut);gap:4px;font-size:13px}.wp-thumb svg{width:26px;height:26px}
.wp-def{background:linear-gradient(135deg,#0b5cad,#4aa3ff);color:#fff;border-color:transparent}.wp-def svg{width:34px;height:34px}
.wp-tile input:checked+.wp-thumb{border-color:var(--acc);box-shadow:0 0 0 3px var(--ring)}
.wp-tile input:focus-visible+.wp-thumb{outline:3px solid var(--acc);outline-offset:2px}
.wp-cap{font-size:13px;font-weight:600;display:grid;line-height:1.3}.wp-cap small{font-weight:400;color:var(--mut)}
.wp-mini{width:72px;aspect-ratio:16/10;border-radius:6px;background:var(--off-soft) center/cover no-repeat;flex:none}
.devgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;align-items:start}
.devgrid>.card{margin:0}
.wbar{display:flex;align-items:center;gap:8px 12px;flex-wrap:wrap;margin:0 0 12px}.wbar form{margin:0}.wbar .agt,.wbar .off{margin-left:auto}.wbar .off+.agt{margin-left:0}
.wbar.card{padding:10px 14px;justify-content:space-between;border-color:var(--warn);background:var(--warn-soft)}
.wbar.card>span{flex:1 1 300px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:14px}.wbar svg{width:16px;height:16px}
.htabs{justify-content:flex-start}.htabs a{flex:0 1 auto;display:inline-flex;align-items:center;gap:6px}
.htabs .cnt{font-size:12px;font-weight:600;padding:1px 7px;border-radius:99px;background:var(--card);color:var(--mut);box-shadow:inset 0 0 0 1px var(--line)}
.htabs a[aria-current=page] .cnt{background:var(--off-soft)}
.htabs .cnt.on{color:var(--ok);background:var(--ok-soft);box-shadow:none}
@media (max-width:520px){.devgrid .dev-acts{gap:8px;flex-wrap:nowrap}.devgrid .dev-acts>*{flex:1 1 auto}.devgrid .dev-acts .push{margin:0}.devgrid .dev{gap:12px;padding:14px}}
.dev-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.dev-head h2{font-size:17px}
.meta{color:var(--mut);font-size:13px;display:flex;gap:4px 12px;flex-wrap:wrap;margin-top:2px}
.dev-acts{display:flex;gap:8px;flex-wrap:wrap;align-items:center;border-top:1px solid var(--line);padding-top:14px}
.dev-acts form{margin:0}.dev-acts .push{margin-left:auto}
.dev .a-stop{display:none}
.dev[data-state=on] .a-wake{display:none}
.dev[data-state=on] .a-stop{display:block}
.dev[data-state=on] .a-remote{background:var(--acc);border-color:var(--acc);color:#fff}
.dev[data-state=stop] .a-stop{display:none}
.dev-note{font-size:13px;color:var(--mut);margin:-4px 0 0}
.dev-note:empty{display:none}
@media (max-width:520px){.dev-acts>*{flex:1 1 100%}.dev-acts .btn{width:100%}.dev-acts .push{margin:6px 0 0}}

/* list rows (settings, users, log) */
.list{display:grid}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px 16px;flex-wrap:wrap;padding:12px 0;border-top:1px solid var(--line)}
.row:first-child{border-top:0;padding-top:0}.row:last-child{padding-bottom:0}
.row-main{min-width:0}.row-main b{font-weight:600}
.log .row{padding:9px 0;align-items:baseline;flex-wrap:nowrap}.log .row-main{flex:1}
.log time{color:var(--mut);font-size:13px;white-space:nowrap}

/* flash */
.flash{display:flex;gap:10px;align-items:flex-start;padding:12px 14px;border-radius:12px;margin-bottom:14px;
background:var(--ok-soft);color:var(--fg);border:1px solid color-mix(in srgb,var(--ok) 35%,transparent)}
.flash.err{background:var(--err-soft);border-color:color-mix(in srgb,var(--err) 35%,transparent)}
.flash.info{background:var(--acc-soft);border-color:color-mix(in srgb,var(--acc) 30%,transparent)}
.flash .i{margin-top:2px}.flash.err .i{color:var(--err)}.flash .i{color:var(--ok)}.flash.info .i{color:var(--acc)}
.flash div{flex:1}.flash ul{margin:6px 0 0;padding-left:18px}.flash li{margin:2px 0}
.flash .x{background:none;border:0;color:var(--mut);cursor:pointer;font-size:20px;line-height:1;padding:0 4px}

/* tabs */
.tabs{display:flex;gap:4px;background:var(--off-soft);padding:4px;border-radius:11px;margin-bottom:16px;overflow-x:auto}
.subtabs{margin-bottom:20px}.sec-head h2{white-space:nowrap}
.tabs a{flex:1;text-align:center;padding:8px 12px;border-radius:8px;text-decoration:none;color:var(--mut);font-weight:600;font-size:14px;white-space:nowrap}
.tabs a[aria-current=page]{background:var(--card);color:var(--fg);box-shadow:var(--shadow),inset 0 0 0 1px var(--line)}
@media (max-width:560px){.tabs{display:grid;grid-template-columns:1fr 1fr;overflow:visible}.tabs a,.htabs a{justify-content:center}.tabs a:last-child:nth-child(odd){grid-column:1/-1}.subtabs{grid-template-columns:repeat(auto-fit,minmax(74px,1fr))}.subtabs a{padding-left:4px;padding-right:4px}.subtabs a:last-child:nth-child(odd){grid-column:auto}
.htabs{grid-template-columns:repeat(var(--hcols,2),minmax(0,1fr))}.htabs a:last-child:nth-child(odd){grid-column:auto}
.htabs a{flex-direction:column;gap:3px;padding:8px 4px;text-align:center;line-height:1.2;white-space:normal;min-height:56px}
.wbar{display:grid;grid-template-columns:1fr 1fr;gap:8px}.wbar>form .btn{width:100%;justify-content:center}
.wbar>*{margin:0!important}.wbar>.agt{grid-column:1/-1;order:4}.wbar>.mut{grid-column:1/-1;order:3;text-align:center;margin-top:-2px!important}
.wbar>.off{order:2}.wbar>form:only-of-type{grid-column:1/-1}.wbar.card{display:flex}}

/* forms */
label{display:block;font-size:13px;font-weight:600;color:var(--fg);margin-bottom:14px}
label .hint{display:block;font-weight:400;color:var(--mut);margin-top:4px}
input,select{font:inherit;font-weight:400;width:100%;height:40px;padding:0 12px;border-radius:9px;border:1px solid var(--line2);background:var(--field);color:var(--fg);margin-top:6px}
input::placeholder{color:var(--faint)}
input[readonly]{background:var(--off-soft)}
.check{display:flex;gap:10px;align-items:flex-start;font-weight:600}
.check input{width:18px;height:18px;margin:2px 0 0;flex:none;accent-color:var(--acc)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}@media(max-width:560px){.grid{grid-template-columns:1fr}}
details.more{border-top:1px solid var(--line);margin:4px 0 16px;padding-top:12px}
details.more summary{cursor:pointer;font-weight:600;font-size:14px;color:var(--mut);list-style:none;display:flex;align-items:center;gap:6px}
details.more summary::-webkit-details-marker{display:none}
details.more summary::before{content:"▸";transition:transform .15s}
details.more[open] summary::before{transform:rotate(90deg)}
details.more[open] summary{margin-bottom:14px}
.cmd{display:flex;gap:8px}.cmd input{margin:0;font-family:ui-monospace,Consolas,monospace;font-size:13px}
ol.steps{margin:0 0 14px;padding-left:20px}ol.steps li{margin:4px 0}
.empty{text-align:center;padding:28px 16px;color:var(--mut)}
.empty .i{width:28px;height:28px;color:var(--faint)}
.foot{color:var(--mut);font-size:13px;margin-top:6px}

/* dialog */
dialog{border:1px solid var(--line);border-radius:14px;padding:20px;max-width:400px;width:calc(100% - 32px);background:var(--card);color:var(--fg);box-shadow:0 20px 50px rgba(0,0,0,.25)}
dialog::backdrop{background:rgba(10,15,20,.5)}
dialog h3{margin-bottom:6px}dialog p{margin:0 0 18px;color:var(--mut)}
dialog .acts{justify-content:flex-end}

/* login */
.login{max-width:380px;margin:10vh auto 0}
.login .logo{width:44px;height:44px;border-radius:12px;margin-bottom:14px}
.login h1{font-size:20px;margin-bottom:4px}.login p{margin:0 0 18px}
"""

ICONS = {
    "power": '<path d="M12 3v9"/><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/>',
    "ext": '<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
    "check": '<path d="M20 6 9 17l-5-5"/>',
    "alert": '<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><path d="M12 16.5v.01"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.5v.01"/>',
    "plus": '<path d="M12 5v14"/><path d="M5 12h14"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/><path d="M12 16v4"/>',
    "copy": '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h10"/>',
}


def icon(name):
    return f'<svg class="i" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


JS_BASE = """
(function(){
  // bersihkan pesan dari URL agar tidak muncul lagi saat halaman dimuat ulang
  var u=new URL(location.href),keep=['tab','edit','agent','tok','reset','new'],dirty=false;
  ['msg','err','waking','stopping'].forEach(function(k){if(u.searchParams.has(k)){u.searchParams.delete(k);dirty=true}});
  for(var k of Array.from(u.searchParams.keys())){if(k.indexOf('f_')===0){u.searchParams.delete(k);dirty=true}}
  if(dirty)history.replaceState(null,'',u.pathname+(u.search||'')+u.hash);
  document.querySelectorAll('.flash .x').forEach(function(b){b.onclick=function(){b.closest('.flash').remove()}});
  var ok=document.querySelector('.flash:not(.err):not(.info)');
  if(ok&&!ok.querySelector('ul'))setTimeout(function(){ok.remove()},6000);

  var dlg=document.getElementById('dlg');
  document.addEventListener('submit',function(e){
    var f=e.target;
    if(f.dataset.confirm&&f.dataset.confirmed!=='1'){
      e.preventDefault();
      if(!dlg||!dlg.showModal){ if(confirm(f.dataset.confirm)){f.dataset.confirmed='1';f.submit()} return; }
      dlg.querySelector('h3').textContent=f.dataset.title||'Yakin?';
      dlg.querySelector('p').textContent=f.dataset.confirm;
      var okb=dlg.querySelector('[value=ok]');okb.textContent=f.dataset.ok||'Ya';
      dlg.onclose=function(){ if(dlg.returnValue==='ok'){f.dataset.confirmed='1';
        if(f.requestSubmit)f.requestSubmit();else f.submit();} };
      dlg.returnValue='';dlg.showModal();okb.focus();return;
    }
    var b=f.querySelector('button[data-busy]');
    if(b)setTimeout(function(){b.disabled=true;b.innerHTML='<span class="spin"></span>'+b.dataset.busy},0);
  });

  document.querySelectorAll('[data-copy]').forEach(function(b){
    b.onclick=function(){var i=document.getElementById(b.dataset.copy);i.select();
      var done=function(){var t=b.innerHTML;b.textContent='Tersalin';setTimeout(function(){b.innerHTML=t},1500)};
      if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(i.value).then(done);
      else{try{document.execCommand('copy');done()}catch(e){}}};
  });
})();
"""

JS_STATUS = """
(function(){
  var T={on:'Menyala',off:'Mati',unknown:'Status tidak dicek',checking:'Mengecek…',
         wake:'Sedang dihidupkan…',stop:'Sedang dimatikan…',slow:'Belum merespons',queue:'Menunggu giliran…'};
  var C={on:'on',off:'',unknown:'',checking:'',wake:'wait',stop:'wait',slow:'bad',queue:'wait'};
  var N={wake:'Biasanya butuh 30–90 detik sampai Windows siap.',stop:'Windows sedang menutup aplikasi lalu mati.',
         slow:'Sudah lebih dari 3 menit. Cek kabel LAN dan pengaturan Wake-on-LAN di BIOS komputer ini.',
         unknown:'Isi IP komputer di Pengaturan agar statusnya bisa dicek.',queue:'Dihidupkan bergantian agar listrik tidak melonjak.'};
  var t0=Date.now();
  function apply(card,s){
    var p=card.dataset.pending,st;
    if(p==='wake'){ if(s===true){card.dataset.pending='';st='on'} else{var el=Date.now()-t0,dl=(+card.dataset.delay||0)*1000;st=el<dl?'queue':el>180000+dl?'slow':'wake'} }
    else if(p==='stop'){ if(s===false){card.dataset.pending='';st='off'} else st='stop'; }
    else st= s===true?'on':s===false?'off':'unknown';
    card.dataset.state=st==='slow'?'off':st==='queue'?'wake':st;
    var pill=card.querySelector('.pill');pill.className='pill '+C[st];pill.lastChild.textContent=T[st];
    card.querySelector('.dev-note').textContent=N[st]||'';
    var w=card.querySelector('.a-wake button');
    if(w){var busy=st==='wake'||st==='stop'||st==='queue';w.disabled=busy;
      if(!w.classList.contains('pwr'))w.innerHTML=st==='wake'?'<span class="spin"></span>Menyalakan…':st==='queue'?'Antre…':w.dataset.label;}
  }
  document.querySelectorAll('.pw form').forEach(function(f){f.addEventListener('submit',function(){
    if(f.dataset.confirm&&f.dataset.confirmed!=='1')return;  // tunggu konfirmasi
    var c=f.closest('.dev');c.dataset.state=f.classList.contains('a-wake')?'wake':'stop'})});
  document.querySelectorAll('.dev').forEach(function(c){
    var w=c.querySelector('.a-wake button');if(w)w.dataset.label=w.innerHTML;
    if(c.dataset.pending)apply(c,null);
  });
  async function refresh(){
    if(document.hidden){paused=true;return}  // tab tidak dilihat: berhenti, lanjut saat dilihat lagi
    try{
      var r=await fetch('/api/status',{cache:'no-store'});
      if(r.status===401){location='/login';return}
      var s=await r.json();
      for(var id in s){var c=document.getElementById('dev-'+id);if(c)apply(c,s[id]);}
    }catch(e){}
    setTimeout(refresh,5000);  // berikutnya setelah yang ini selesai (tidak menumpuk bila lambat)
  }
  var paused=false;
  document.addEventListener('visibilitychange',function(){if(!document.hidden&&paused){paused=false;refresh()}});
  // tab kategori di Beranda
  var htabs=document.querySelectorAll('.htabs a[data-g]');
  function showTab(g){var ok=false;htabs.forEach(function(t){if(t.dataset.g===g)ok=true});if(!ok)return;
    htabs.forEach(function(t){if(t.dataset.g===g)t.setAttribute('aria-current','page');else t.removeAttribute('aria-current')});
    document.querySelectorAll('.hgrp').forEach(function(s){s.hidden=s.id!==g});
    try{localStorage.setItem('wol-tab',document.getElementById(g).dataset.label)}catch(e){}}
  htabs.forEach(function(t){t.onclick=function(e){e.preventDefault();showTab(t.dataset.g);history.replaceState(null,'',location.pathname+location.search+'#'+t.dataset.g)}});
  if(htabs.length){var nav=document.querySelector('.htabs'),want=nav.dataset.focus||(location.hash||'').slice(1);
    if(!want){try{var l=localStorage.getItem('wol-tab');document.querySelectorAll('.hgrp').forEach(function(s){if(s.dataset.label===l)want=s.id})}catch(e){}}
    showTab(want||htabs[0].dataset.g)}
  function counts(){htabs.forEach(function(t){var sec=document.getElementById(t.dataset.g),c=t.querySelector('.cnt');if(!sec||!c)return;
    var all=sec.querySelectorAll('.dev'),on=0,isSrv=!all.length;
    if(isSrv){all=sec.querySelectorAll('[id^="hvm-"]');all.forEach(function(e){if(e.querySelector('.pill.on'))on++})}
    else all.forEach(function(e){if(e.dataset.state==='on')on++});
    c.textContent=on+'/'+all.length;c.classList.toggle('on',on>0);c.title=on+' dari '+all.length+(isSrv?' aktif':' menyala')})}
  var _apply=apply;apply=function(c,s){_apply(c,s);counts()};
  refresh();
  async function vms(){
    try{
      var v=await (await fetch('/api/vmstatus',{cache:'no-store'})).json();
      for(var k in v){var e=document.getElementById('hvm-'+k);if(!e||e.dataset.busy)continue;
        var pl=e.querySelector('.pill');pl.className='pill '+(v[k]?'on':'bad');pl.lastChild.textContent=v[k]?'Aktif':'Tidak terjangkau';}
      counts();
    }catch(e){}
  }
  if(document.querySelector('[id^="hvm-"]')){vms();setInterval(vms,15000)}
})();
"""

LOG_LABELS = {
    "login": "Masuk ke panel", "login-admin-luar-ditolak": "Admin ditolak: masuk dari luar jaringan sekolah", "nyalakan": "Menyalakan", "nyalakan-semua": "Menghidupkan semua", "matikan-semua": "Mematikan semua", "perbarui-agen-semua": "Memperbarui agen", "matikan": "Mematikan",
    "simpan-perangkat": "Menyimpan data komputer", "hapus-perangkat": "Menghapus komputer",
    "simpan-pengguna": "Menyimpan pengguna", "hapus-pengguna": "Menghapus pengguna",
    "ganti-password": "Mengganti password", "pengaturan-umum": "Mengubah pengaturan umum",
    "token-agen": "Membuat perintah pasang agen", "unduh-agen": "Pemasang agen diunduh",
    "lepas-agen": "Melepas agen", "ip-berubah": "IP berubah, diperbarui otomatis",
    "pindai": "Memindai aplikasi", "uninstall": "Uninstall", "uninstall-gagal": "Uninstall gagal",
    "hapus-otomatis": "Hapus otomatis", "hapus-otomatis-gagal": "Hapus otomatis gagal", "blokir-aplikasi": "Blokir aplikasi", "lihat-layar": "Membuka Layar",
    "aturan-aplikasi": "Mengubah aturan aplikasi", "perbarui-agen": "Memperbarui agen",
    "terminal": "Membuka terminal", "terminal-izin": "Mengizinkan terminal", "cek-agen": "Cek agen server", "terminal-cabut": "Mencabut izin terminal",
    "terminal-gagal": "Gagal membuka kunci terminal", "terminal-buka-kunci": "Membuka kunci terminal",
    "wallpaper": "Menerapkan wallpaper", "wallpaper-dikembalikan": "Mengembalikan wallpaper yang diganti",
    "wallpaper-gagal-dikembalikan": "Gagal mengembalikan wallpaper", "wallpaper-setujui": "Menyetujui wallpaper yang diganti",
    "wallpaper-otomatis": "Mengubah kembalikan wallpaper otomatis", "wallpaper-unggah": "Mengunggah wallpaper", "wallpaper-hapus": "Menghapus wallpaper",
    "cari-jaringan": "Mencari agen di jaringan", "perbarui-ip": "Memperbarui IP komputer",
    "tambah-dari-jaringan": "Menambah komputer dari pencarian jaringan", "tambah-dari-skrip": "Menambah komputer dari skrip",
    "tambah-vm": "Menambah VM", "ubah-vm": "Mengubah data VM", "hapus-vm": "Menghapus VM", "unduh-vm": "Skrip pasang VM diunduh",
    "vm-os-upgrade": "Update OS", "vm-os-upgrade-gagal": "Update OS gagal", "vm-app-update": "Update aplikasi",
    "vm-app-update-gagal": "Update aplikasi gagal", "vm-reboot": "Reboot", "vm-reboot-gagal": "Reboot gagal",
}


def page(title, body, script=""):
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<title>{E(title)}</title><style>{CSS}</style></head><body><div class="wrap">{body}</div>
<dialog id="dlg" aria-labelledby="dlg-t"><form method="dialog"><h3 id="dlg-t">Yakin?</h3><p></p>
<div class="acts"><button class="btn" value="cancel">Batal</button><button class="btn danger-solid" value="ok">Ya</button></div></form></dialog>
<script>{JS_BASE}{script}</script></body></html>"""


def flash(q):
    msg = q.get("msg", [""])[0]
    if not msg:
        return ""
    err = bool(q.get("err"))
    parts = msg.split(" · ")
    if len(parts) > 1:  # hasil Tes: judul + daftar
        head, *items = parts
        if " — " in head:
            head, first = head.split(" — ", 1)
            items.insert(0, first)
        body = f"<b>{E(head)}</b><ul>{''.join(f'<li>{E(i)}</li>' for i in items)}</ul>"
        kind = "info"
    else:
        body = E(msg)
        kind = "err" if err else ""
    role = "alert" if err else "status"
    ic = "alert" if err else "info" if kind == "info" else "check"
    return (f'<div class="flash {kind}" role="{role}">{icon(ic)}<div>{body}</div>'
            f'<button class="x" type="button" aria-label="Tutup">×</button></div>')


def shell(user, csrf, active, content, q, script=""):
    links, sub = [("/", "Beranda")], []
    if is_admin(user):
        # menu digabung: Komputer = Aplikasi | Pasang | Wallpaper | Layar, Server = Server | Log | Terminal
        comp = [("/apps", "Aplikasi"), ("/pasang", "Pasang"), ("/wallpaper", "Wallpaper")]
        if any(dev_kind(d) == "lab" for d in CFG.get("devices", [])):
            comp.append(("/layar", "Layar"))
        srv = [("/servers", "Server")]
        if CFG.get("vms"):
            srv.append(("/logs", "Log"))
        if any(v.get("terminal") for v in CFG.get("vms", [])):
            srv.append(("/terminal", "Terminal"))
        for label, grp in (("Komputer", comp), ("Server", srv)):
            here = any(h == active for h, _ in grp)
            links.append((active if here else grp[0][0], label))
            if here and len(grp) > 1:
                sub = grp
        links.append(("/settings", "Pengaturan"))
    if not is_admin(user):  # menu pengguna biasa masih lega: Akun tetap terlihat
        links.append(("/account", "Akun"))
    nav = "".join(f'<a href="{h}"{" aria-current=page" if h == active else ""}>{t}</a>' for h, t in links)
    if sub:
        content = ('<nav class="tabs subtabs" aria-label="Sub-menu">'
                   + "".join(f'<a href="{h}"{" aria-current=page" if h == active else ""}>{t}</a>' for h, t in sub)
                   + "</nav>" + content)
    acc = ' aria-current="page"' if active == "/account" else ""
    return page("WOL Panel", f"""<header class="top">
<div class="brand"><a href="/" class="logo" aria-label="Beranda">{icon('power')}</a><span><a href="/" class="bname"><b>WOL Panel</b></a>
<a class="who" href="/account" title="Akun &amp; ganti password"{acc}>{E(user)} · {'admin' if is_admin(user) else 'pengguna'}</a></span></div>
<nav class="nav" aria-label="Menu">{nav}<form method="post" action="/logout">{hidden(csrf)}
<button class="btn quiet sm">Keluar</button></form></nav></header>
<main>{flash(q)}{content}</main>""", script)


def hidden(csrf, **kw):
    return f'<input type="hidden" name="csrf" value="{csrf}">' + "".join(
        f'<input type="hidden" name="{k}" value="{E(str(v))}">' for k, v in kw.items())


def confirm(text, ok="Ya", title="Yakin?"):
    return f'data-confirm="{E(text)}" data-ok="{E(ok)}" data-title="{E(title)}"'


def del_form(action, csrf, text, title="Hapus?", **fields):
    return (f'<form method="post" action="{action}" {confirm(text, "Hapus", title)}>'
            f'{hidden(csrf, **fields)}<button class="btn quiet danger sm">Hapus</button></form>')


def login_page(err="", external=False):
    e = (f'<div class="flash err" role="alert">{icon("alert")}<div>{E(err)}</div></div>') if err else ""
    if external:
        e += '<p class="mut small" style="margin:0 0 12px">Dari luar jaringan sekolah hanya akun pengguna yang bisa masuk. Admin masuk lewat jaringan sekolah atau VPN.</p>'
    return page("Masuk – WOL Panel", f"""<main class="login"><div class="card" style="padding:24px">
<span class="logo">{icon('power')}</span><h1>WOL Panel</h1>
<p class="mut">Masuk untuk menyalakan atau mematikan komputer.</p>{e}
<form method="post" action="/login"><label>Nama pengguna<input name="u" autocomplete="username" autocapitalize="none" required autofocus></label>
<label>Password<input name="p" type="password" autocomplete="current-password" required></label>
<button class="btn primary" style="width:100%" data-busy="Memeriksa…">Masuk</button></form></div></main>""")


def fmt_time(ts):
    try:
        d, t = ts.split(" ")
    except ValueError:
        return ts
    today = time.strftime("%Y-%m-%d")
    yest = time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400))
    if d == today:
        return t[:5]
    if d == yest:
        return "Kemarin " + t[:5]
    y, m, dd = d.split("-")
    return f"{int(dd)}/{int(m)} {t[:5]}"


def log_list(n=8):
    names = {d["id"]: d["name"] for d in CFG.get("devices", [])}
    rows = []
    for r in read_log(n * 10):
        if len(rows) >= n:
            break
        if len(r) < 5:
            continue
        ts, who, act, target, ip = r[:5]
        target = clean_text(target)  # baris lama yang terlanjur berisi karakter rusak
        if act == "login":  # tetap tercatat di wol.log, tapi menutupi kejadian penting di Beranda
            continue
        label = LOG_LABELS.get(act, act)
        if (act.startswith("vm-") or act.startswith("terminal")) and ":" in target:
            label += " " + target.split(":", 1)[1]
        elif act.startswith(("uninstall", "hapus-otomatis", "perbarui-agen", "ip-berubah", "blokir-aplikasi")) and ":" in target:
            did, info = target.split(":", 1)
            label += f" di {names.get(did, did)} — {info}"
        elif act in ("pindai", "aturan-aplikasi"):
            label += f" {names.get(target, target)}" if target not in ("-", "", "semua") else (" semua komputer" if target == "semua" else "")
        elif target not in ("-", "") and act not in ("simpan-pengguna", "hapus-pengguna", "ganti-password"):
            label += f" {names.get(target, target)}"
        elif act in ("simpan-pengguna", "hapus-pengguna"):
            label += f" {target}"
        who = "Sistem" if who in ("-", "cli") else who
        rows.append(f'<div class="row"><div class="row-main"><b>{E(who)}</b> <span class="mut">{E(label)}</span>'
                    + (f' <span class="mut small">· {E(ip)}</span>' if ip not in ("-", "") else "")
                    + f'</div><time>{E(fmt_time(ts))}</time></div>')
    return "".join(rows)


def wake_group_run(devs, user, ip):
    """Hidupkan komputer satu per satu dengan jeda (mencegah lonjakan listrik). Dijalankan di thread."""
    failed = []
    try:
        for i, d in enumerate(devs):
            if i:
                end = time.time() + WAKE_JOB["gap"]
                while time.time() < end and not WAKE_JOB.get("stop"):
                    time.sleep(0.5)
            if WAKE_JOB.get("stop"):
                break
            try:
                send_wol(d)
                WAKE_COOLDOWN[d["id"]] = time.time()
            except Exception:
                failed.append(d["name"])
            WAKE_JOB["done"] = i + 1
    finally:
        WAKE_JOB.update(running=False, end=time.time())
        sent = WAKE_JOB.get("done", 0) - len(failed)
        note = " (dihentikan)" if WAKE_JOB.get("stop") else ""
        write_log(user, "nyalakan-semua", f"{WAKE_JOB['group']}: {sent}/{len(devs)} komputer{note}"
                  + (f", gagal: {', '.join(failed)}" if failed else ""), ip)


def agent_outdated(d):
    v = d.get("agent_version")
    return bool(d.get("agent_secret") and v and MIN_UPDATABLE <= v < template_version())


def agent_update_group(devs, user, ip):
    """Perbarui agen beberapa komputer sekaligus (latar belakang, maks. 4 bersamaan)."""
    def one(d):
        if d["id"] in SCAN_BUSY:
            return False
        SCAN_BUSY.add(d["id"])
        try:
            return agent_update(d, user)[0]
        finally:
            SCAN_BUSY.discard(d["id"])
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            ok = sum(ex.map(one, devs))
    finally:
        AGENT_JOB.update(running=False)
    write_log(user, "perbarui-agen-semua", f"{AGENT_JOB['group']}: {ok}/{len(devs)} komputer"
              + (" (yang gagal biasanya sedang mati)" if ok < len(devs) else ""), ip)


def agent_group_tool(csrf, group, devs):
    """Tombol Perbarui agen (n) untuk satu kategori di Beranda (admin)."""
    if AGENT_JOB.get("running") and AGENT_JOB["group"] == group:
        return (f'<span class="mut small agt">Memperbarui agen {AGENT_JOB["n"]} komputer… '
                f'muat ulang halaman untuk melihat hasilnya</span>')
    old = [d for d in devs if agent_outdated(d)]
    if not old or AGENT_JOB.get("running"):
        return ""
    msg = (f"Agen di {len(old)} komputer {group} diperbarui ke versi {template_version()}. "
           f"Komputer harus menyala; yang mati dilewati dan bisa diperbarui nanti.")
    return (f'<form class="agt" method="post" action="/agent-update-group" {confirm(msg, "Perbarui", "Perbarui agen " + group + "?")}>'
            f'{hidden(csrf, group=group)}<button class="btn sm" data-busy="Memulai…">Perbarui agen ({len(old)})</button></form>')


def shutdown_group_form(csrf, group, devs):
    """Tombol Matikan semua untuk satu kategori (min. 2 komputer beragen)."""
    if sum(1 for d in devs if d.get("agent_secret") and d.get("ip")) < 2:
        return ""
    msg = (f"Semua komputer di {group} yang menyala akan mati {SHUTDOWN_DELAY} detik setelah perintah sampai "
           f"(muncul peringatan di layar). Pekerjaan yang belum disimpan bisa hilang.")
    return (f'<form class="off" method="post" action="/shutdown-group" {confirm(msg, "Matikan semua", "Matikan semua " + group + "?")}>'
            f'{hidden(csrf, group=group)}<button class="btn sm danger" data-busy="Mengirim…">{icon("power")}Matikan semua</button></form>')


def wake_group_bar(csrf, group, devs, extra=""):
    """Tombol Hidupkan / Matikan semua untuk satu kategori di Beranda (min. 2 komputer), plus alat admin (extra)."""
    if len(devs) < 2:
        return f'<div class="wbar">{extra}</div>' if extra else ""
    gap = int(CFG.get("wake_gap", 10))
    off = shutdown_group_form(csrf, group, devs)
    if WAKE_JOB.get("running"):
        if WAKE_JOB["group"] != group:
            return f'<div class="wbar">{off}{extra}</div>' if off or extra else ""
        n = len(WAKE_JOB["ids"])
        eta = time.strftime("%H:%M", time.localtime(WAKE_JOB["start"] + (n - 1) * WAKE_JOB["gap"]))
        return (f'<div class="wbar card"><span>{icon("power")}<b>Menghidupkan {n} komputer</b> satu per satu, jeda {WAKE_JOB["gap"]} detik'
                f' · selesai sekitar {eta}</span>'
                f'<form method="post" action="/wake-group/stop">{hidden(csrf)}<button class="btn sm">Hentikan</button></form></div>'
                + (f'<div class="wbar">{extra}</div>' if extra else ""))
    msg = (f"Komputer di {group} yang masih mati dihidupkan satu per satu dengan jeda {gap} detik agar listrik tidak melonjak. "
           f"Komputer yang sudah menyala dilewati.")
    return (f'<div class="wbar"><form method="post" action="/wake-group" {confirm(msg, "Hidupkan", "Hidupkan semua " + group + "?")}>'
            f'{hidden(csrf, group=group)}<button class="btn sm" data-busy="Mengecek…">{icon("power")}Hidupkan semua</button></form>'
            f'<span class="mut small">bergantian, jeda {gap} detik</span>{off}{extra}</div>')


def home_servers(csrf):
    """Ringkasan Server / VM di Beranda (admin): status, pembaruan, dan pintasan."""
    vms = CFG.get("vms", [])
    if not vms:
        return ""
    rows = []
    for vm in vms:
        st = VMSTATE.get(vm["id"]) or {}
        d = st.get("data") or {}
        job = VM_JOBS.get(vm["id"])
        running = bool(job and job.get("end") is None)
        tags = []
        if running:
            tags.append(f'<span class="tag warn">{E(VM_ACTIONS.get(job["action"], job["action"]))} berjalan…</span>')
        elif time.time() - st.get("rebooting", 0) < 900:
            tags.append('<span class="tag warn">Sedang restart…</span>')
        if st.get("error"):
            tags.append(f'<span class="tag bad" title="{E(st["error"])}">Cek gagal</span>')
        elif d:
            up, sec = int(d.get("upgradable") or 0), int(d.get("security") or 0)
            if up:
                tags.append(f'<span class="tag {"bad" if sec else "warn"}">{up} pembaruan OS' + (f" · {sec} keamanan" if sec else "") + "</span>")
            b = d.get("app_behind")
            if d.get("app") and b not in (None, "", "0", "?"):
                tags.append(f'<span class="tag warn">{E(b)} commit baru</span>')
            if d.get("reboot") == "1":
                tags.append('<span class="tag bad">Perlu reboot</span>')
            hv = int(d.get("version") or 0)
            if hv and hv < vm_template_version():
                tags.append(f'<span class="tag warn">wol-update v{hv}</span>')
            if not tags:
                tags.append('<span class="tag ok">Terbaru</span>')
        else:
            tags.append('<span class="tag">Belum dicek</span>')
        tags += vm_status_tags(vm)
        cab = check_all_badge(vm["id"])
        if cab:
            tags.insert(0, cab)
        agt = agent_summary_tag(vm["id"])
        if agt:
            tags.append(agt)
        lj = st.get("last_job")
        if lj and lj.get("rc") not in (0, None) and not running:
            tags.append(f'<span class="tag bad">{E(VM_ACTIONS.get(lj["action"], lj["action"]))} gagal</span>')
        meta = [E(vm["host"])]
        if d.get("os"):
            meta.append(E(d["os"]))
        if d.get("uptime"):
            meta.append(fmt_uptime(d["uptime"]))
        if d.get("disk"):
            meta.append(f"disk {E(d['disk'])}")
        if st.get("checked"):
            meta.append("dicek " + fmt_time(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st["checked"]))))
        term = (f'<a class="btn sm" href="/terminal?vm={quote(vm["id"])}">Terminal</a>' if vm.get("terminal") else "")
        busy = ' data-busy="1"' if running else ""
        pill = ('<span class="pill wait"><span class="dot"></span><span>Sedang diproses</span></span>' if running else
                '<span class="pill"><span class="dot"></span><span>Mengecek…</span></span>')
        rows.append(f"""<div class="row" id="hvm-{E(vm['id'])}"{busy}><div class="row-main">
<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><b>{E(vm['name'])}</b>{pill}</div>
<div class="meta">{''.join(f'<span>{m}</span>' for m in meta)}</div>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">{''.join(tags)}</div></div>
<div class="acts">{term}<a class="btn sm" href="/servers#vm-{quote(vm['id'])}">Kelola</a></div></div>""")
    plans = [(vm, vm_update_plan(vm)) for vm in vms if not vm_job_running(vm["id"])]
    plans = [(vm, st) for vm, st in plans if st]
    upd = ""
    if plans:
        lines = "; ".join(f"{vm['name']}: " + ", ".join(VM_ACTIONS[a] for a in st) for vm, st in plans)
        note = " WOL Panel diupdate paling akhir lalu restart sebentar." if any(is_panel_vm(vm) for vm, _ in plans) else ""
        upd = (f'<form method="post" action="/servers/update-all" {confirm(lines + "." + note + " Aplikasi yang diupdate tidak bisa diakses ±1 menit.", "Update semua", f"Update {len(plans)} VM?")}>'
               f'{hidden(csrf, back="home")}<button class="btn sm primary" data-busy="Memulai…">Update semua ({len(plans)})</button></form>')
    return (f'<div class="sec-head" style="margin-top:0"><h2 style="white-space:nowrap">{len(vms)} server</h2><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">{upd}'
            f'<form method="post" action="/servers/check">{hidden(csrf, id="semua", back="home")}<button class="btn sm" data-busy="Memulai…">Cek semua</button></form>'
            f'<a class="small" href="/servers">Buka Server</a></div></div>'
            f'{check_all_banner()}<div class="card"><div class="list">{"".join(rows)}</div></div>'
            + ('<script>setTimeout(function(){var s=document.getElementById(\'cekSemua\');'
               'if(s&&s.offsetParent!==null&&!document.querySelector(\'details.menu[open],dialog[open]\'))location.reload()},4000)</script>'
               if check_all_active() else ""))


def home_page(user, csrf, q):
    waking, stopping = q.get("waking", [""])[0], q.get("stopping", [""])[0]
    cards = []
    by_group, devs_by_group = {}, {}
    job = WAKE_JOB if WAKE_JOB.get("running") else {}
    for d in user_devices(user):
        did = E(d["id"])
        devs_by_group.setdefault(clean_group(d.get("group")), []).append(d)
        pending = "wake" if d["id"] == waking else "stop" if d["id"] == stopping else ""
        delay = 0
        if job and d["id"] in job["ids"]:  # sedang/akan dihidupkan bergantian
            pending = "wake"
            delay = max(0, int(job["start"] + job["ids"].index(d["id"]) * job["gap"] - time.time()))
        stop = ""
        if d.get("agent_secret"):
            stop = (f'<form class="a-stop push" method="post" action="/shutdown" '
                    f'{confirm(d["name"] + " akan mati 10 detik setelah ini. Pekerjaan yang belum disimpan di komputer itu akan hilang.", "Matikan", "Matikan " + d["name"] + "?")}>'
                    f'{hidden(csrf, id=d["id"])}<button class="btn danger" data-busy="Mengirim…">{icon("power")}Matikan</button></form>')
        warn = ""
        if is_admin(user):
            nf = len(flagged(d["id"]))
            tags = []
            if nf:
                tags.append(f'<a class="tag warn" href="/apps?dev={quote(d["id"])}">{nf} aplikasi cocok aturan</a>')
            if wp_flagged(d):
                tags.append('<a class="tag bad" href="/wallpaper#wpdrift" title="Wallpaper berbeda dari yang disetujui">wallpaper diganti</a>')
            if tags:
                warn = f'<div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">{"".join(tags)}</div>'
        edit = (f'<div class="adm"><form method="post" action="/devices/test">{hidden(csrf, id=d["id"], back="home")}'
                f'<button class="lnk" data-busy="Mengetes…" title="Cek port, ARP, ping, dan agen">Tes</button></form>'
                f'<a class="lnk" href="/settings?edit={quote(d["id"])}#form-dev">Ubah</a>'
                + (f'<form method="post" action="/devices/agent-update">{hidden(csrf, id=d["id"], back="home")}'
                   f'<button class="lnk" data-busy="Memperbarui…" title="Agen v{d.get("agent_version")} → v{template_version()}">Perbarui agen</button></form>'
                   if agent_outdated(d) else "") + '</div>' if is_admin(user) else "")
        if not is_admin(user):  # pengguna biasa: satu tombol power besar
            off = (f'<form class="a-stop" method="post" action="/shutdown" '
                   f'{confirm(d["name"] + " akan mati 10 detik setelah ini. Simpan dulu pekerjaan di komputer itu.", "Matikan", "Matikan " + d["name"] + "?")}>'
                   f'{hidden(csrf, id=d["id"])}<button class="pwr" aria-label="Matikan {E(d["name"])}">{icon("power")}</button>'
                   f'<span class="pwr-t">Tekan untuk mematikan</span></form>' if d.get("agent_secret") else
                   f'<div class="pwr-on"><span class="pwr" aria-hidden="true">{icon("power")}</span><span class="pwr-t">Menyala</span></div>')
            cards.append(f"""<article class="card dev pw" id="dev-{did}" data-state="checking" data-pending="{pending}" data-delay="{delay}">
<h2>{E(d['name'])}</h2><span class="pill"><span class="dot"></span><span>Mengecek…</span></span>
<form class="a-wake" method="post" action="/wake">{hidden(csrf, id=d['id'])}<button class="pwr" aria-label="Hidupkan {E(d['name'])}">{icon('power')}</button>
<span class="pwr-t">Tekan untuk menghidupkan</span></form>{off}
<p class="dev-note" aria-live="polite"></p>
<a class="btn a-remote" href="{E(d.get('remote_url') or DEFAULT_REMOTE)}" target="_blank" rel="noopener noreferrer">Buka Remote {icon('ext')}</a></article>""")
            by_group.setdefault(clean_group(d.get("group")), []).append(cards.pop())
            continue
        cards.append(f"""<article class="card dev" id="dev-{did}" data-state="checking" data-pending="{pending}" data-delay="{delay}">
<div class="dev-head"><div><h2>{E(d['name'])}</h2>
<div class="meta"><span>{E(d.get('ip') or 'IP belum diisi')}</span><span class="mono">{E(d['mac'])}</span></div>{warn}{edit}</div>
<span class="pill"><span class="dot"></span><span>Mengecek…</span></span></div>
<p class="dev-note" aria-live="polite"></p>
<div class="dev-acts">
<form class="a-wake" method="post" action="/wake">{hidden(csrf, id=d['id'])}<button class="btn primary" data-busy="Mengirim…">{icon('power')}Hidupkan</button></form>
<a class="btn a-remote" href="{E(d.get('remote_url') or DEFAULT_REMOTE)}" target="_blank" rel="noopener noreferrer" title="Buka remote desktop">Remote {icon('ext')}</a>
{stop}</div></article>""")
        by_group.setdefault(clean_group(d.get("group")), []).append(cards.pop())
    by_group = keep_group_order(by_group)
    if not by_group:
        tip = ('<a class="btn primary" href="/settings?new=1#form-dev">' + icon("plus") + 'Tambah komputer</a>') if is_admin(user) \
            else '<p class="small">Belum ada komputer yang diizinkan untuk akun ini. Hubungi admin.</p>'
        cards.append(f'<div class="card empty">{icon("monitor")}<h3 style="margin:8px 0 4px">Belum ada komputer</h3>'
                     f'<p class="small" style="margin:0 0 14px">Tambahkan komputer yang ingin dinyalakan lewat panel ini.</p>{tip}</div>')
    attention = ""
    if is_admin(user) and CFG.get("pending"):
        n = len(CFG["pending"])
        attention += (f'<div class="card" style="border-color:var(--acc);display:flex;align-items:center;gap:12px;flex-wrap:wrap">'
                      f'<span><b>{n} komputer</b> mendaftar lewat skrip dan menunggu ditambahkan.</span>'
                      f'<a class="btn sm primary" href="/settings?tab={KIND_TAB[dev_kind(CFG["pending"][0])]}#pending">Lihat</a></div>')
    if is_admin(user):
        fl = failures()
        if fl:
            rows = []
            for d, aid, f in fl[:10]:
                a = next((x for x in (SCANS.get(d["id"]) or {}).get("apps", []) if x.get("id") == aid), {"id": aid, "name": f["name"]})
                t = fmt_time(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(f["time"])))
                who = "otomatis" if f.get("by") == "otomatis" else f"oleh {f.get('by')}"
                dismiss = (f'<form method="post" action="/apps/dismiss">{hidden(csrf, dev=d["id"], app=aid)}'
                           f'<button class="btn quiet sm" title="Sembunyikan dan jangan hapus otomatis lagi">Abaikan</button></form>')
                rows.append(f'<div class="row"><div class="row-main"><b>{E(f["name"])}</b> <span class="mut">di {E(d["name"])}</span>'
                            f'<div class="small" style="color:var(--err)">{E(f["msg"])}</div>'
                            f'<div class="mut small">Gagal {who} · {E(t)}</div></div>'
                            f'<div class="acts">{dismiss}{uninstall_form(csrf, d, a, back="home", label="Coba lagi")}</div></div>')
            more = f'<p class="foot" style="margin-top:10px">dan {len(fl) - 10} lainnya di menu Aplikasi.</p>' if len(fl) > 10 else ""
            attention += (f'<div class="sec-head"><h2>Perlu ditangani manual <span class="tag bad">{len(fl)}</span></h2>'
                         f'<a class="small" href="/apps">Buka Aplikasi</a></div>'
                         f'<div class="card" style="border-color:color-mix(in srgb,var(--err) 40%,var(--line))"><div class="list">{"".join(rows)}</div>'
                         f'<p class="mut small" style="margin:12px 0 0">Uninstall manual lewat Settings → Apps di komputer tersebut, lalu klik Pindai di menu Aplikasi. '
                         f'Item hilang sendiri setelah aplikasinya tidak terdeteksi lagi.</p>{more}</div>')
    servers = home_servers(csrf) if is_admin(user) else ""
    # ---- tab per kategori (+ Server untuk admin)
    focus = waking or stopping
    tabs = []
    for i, (g, gc) in enumerate(by_group.items()):
        gid = f"k{i}"
        if focus and any(f'id="dev-{E(focus)}"' in c for c in gc):
            focus = gid
        gd = devs_by_group.get(g, [])
        tool = agent_group_tool(csrf, g, gd) if is_admin(user) else ""
        tabs.append((gid, g, len(gc), f'{wake_group_bar(csrf, g, gd, tool)}<div class="devgrid">{"".join(gc)}</div>'))
    if servers:
        tabs.append(("srv", "Server", len(CFG.get("vms", [])), servers))
    if len(tabs) > 1 and not is_admin(user) and sum(t[2] for t in tabs) <= 6:
        # pengguna biasa dengan sedikit komputer: tampilkan semuanya sekaligus, tanpa perlu pindah tab
        groups_html = "".join(f'<div class="sec-head"><h2>{E(label)}</h2></div><section class="hgrp" id="{gid}">{content}</section>'
                              for gid, label, n, content in tabs)
    elif len(tabs) > 1:
        nav = "".join(f'<a href="#{gid}" data-g="{gid}"><span>{E(label)}</span> <span class="cnt" data-n="{n}">{n}</span></a>'
                      for gid, label, n, _ in tabs)
        secs = "".join(f'<section class="hgrp" id="{gid}" data-label="{E(label)}"{"" if i == 0 else " hidden"}>{content}</section>'
                       for i, (gid, label, n, content) in enumerate(tabs))
        cols = len(tabs) if len(tabs) <= 3 else 2 if len(tabs) == 4 else 3  # kolom tab di HP
        groups_html = (f'<nav class="tabs htabs" style="--hcols:{cols}" aria-label="Kategori"{f" data-focus={chr(34)}{focus}{chr(34)}" if focus in [t[0] for t in tabs] else ""}>{nav}</nav>{secs}')
    elif tabs:
        gid, label, n, content = tabs[0]
        groups_html = f'<div class="sec-head"><h2>{E(label)}</h2></div><section class="hgrp" id="{gid}">{content}</section>'
    else:
        groups_html = "".join(cards)
    log = ""
    if is_admin(user):
        rows = log_list()
        if rows:
            log = f'<div class="sec-head"><h2>Aktivitas terakhir</h2></div><div class="card log"><div class="list">{rows}</div></div>'
    body = (attention + groups_html + log
            + '<p class="foot">Status diperbarui otomatis setiap 5 detik.</p>')
    return shell(user, csrf, "/", body, q, JS_STATUS)


def settings_page(user, csrf, q):
    tab = q.get("tab", [""])[0]
    one = lambda k: q.get(k, [""])[0]
    dev = next((d for d in CFG["devices"] if d["id"] in (one("edit"), one("agent"))), None)
    if dev:
        tab = KIND_TAB[dev_kind(dev)]
    elif one("f_kind") in KINDS:
        tab = KIND_TAB[one("f_kind")]
    elif tab not in ("komputer", "lab") and ("new" in q or any(k.startswith("f_") and k != "f_u" for k in q)):
        tab = "komputer"
    if "reset" in q or "f_u" in q:
        tab = "pengguna"
    if tab not in ("komputer", "lab", "pengguna", "umum"):
        tab = "komputer"
    cnt = lambda k: sum(1 for d in CFG["devices"] if dev_kind(d) == k)
    pend = lambda k: sum(1 for p in CFG.get("pending", []) if dev_kind(p) == k)
    label = lambda k: KINDS[k] + f' <span class="tag">{cnt(k)}</span>' + (f' <span class="tag warn" title="Menunggu ditambahkan">+{pend(k)}</span>' if pend(k) else "")
    tabs = "".join(f'<a href="/settings?tab={k}"{" aria-current=page" if k == tab else ""}>{t}</a>'
                   for k, t in (("komputer", label("desktop")), ("lab", label("lab")), ("pengguna", "Pengguna"), ("umum", "Umum")))
    if tab in ("komputer", "lab"):
        kind = "lab" if tab == "lab" else "desktop"
        body = settings_devices(user, csrf, q, kind)
        # semua formulir di tab ini membawa jenisnya, agar setelah disimpan kembali ke tab yang sama
        tag = f'name="csrf" value="{csrf}">'
        body = body.replace(tag, tag + f'<input type="hidden" name="kind" value="{kind}">')
    else:
        body = {"pengguna": settings_users, "umum": settings_general}[tab](user, csrf, q)
    return shell(user, csrf, "/settings", f'<nav class="tabs" aria-label="Bagian pengaturan">{tabs}</nav>{body}', q)


def settings_devices(user, csrf, q, kind="desktop"):
    tabq = f"/settings?tab={KIND_TAB[kind]}"
    edit_id = q.get("edit", [""])[0]
    ed = next((d for d in CFG["devices"] if d["id"] == edit_id), None)
    f = {k: v[0] for k, v in q.items() if k.startswith("f_")}

    # ---- kartu pasang agen
    agent_card = ""
    aid, atok = q.get("agent", [""])[0], q.get("tok", [""])[0]
    adev = next((d for d in CFG["devices"] if d["id"] == aid), None)
    if adev and atok in AGENT_TOKENS and AGENT_TOKENS[atok][1] > time.time():
        try:
            panel = f"http://{local_ip_for(adev['ip'])}:{int(CFG.get('port', 8080))}"
        except OSError:
            panel = "http://IP-PANEL:8080"
        cmd = f"irm {panel}/agent/{atok}.ps1 | iex"
        remove = (f'<form method="post" action="/devices/agent-remove" '
                  f'{confirm("Tombol Matikan untuk " + adev["name"] + " akan hilang. Agen di Windows tetap terpasang sampai dihapus manual (lihat README).", "Lepas agen", "Lepas agen?")}>'
                  f'{hidden(csrf, id=adev["id"])}<button class="btn quiet danger sm">Lepas agen</button></form>')
        agent_card = f"""<section class="card" id="agent" style="border-color:var(--acc)">
<h2>Pasang agen Matikan di {E(adev['name'])}</h2>
<ol class="steps"><li>Di komputer <b>{E(adev['name'])}</b>, klik kanan tombol Start lalu pilih <b>Terminal (Admin)</b>.</li>
<li>Salin perintah di bawah, tempel di Terminal, lalu tekan Enter.</li>
<li>Setelah muncul tulisan hijau <b>Berhasil</b>, klik <b>Tes</b> pada komputer ini.</li></ol>
<div class="cmd"><input id="agentcmd" readonly value="{E(cmd)}" aria-label="Perintah pasang agen">
<button class="btn" type="button" data-copy="agentcmd">{icon('copy')}Salin</button></div>
<p class="mut small" style="margin:10px 0 12px">Perintah berlaku 15 menit. Agen hanya menerima perintah dari panel ini, dan setiap perintah ditandatangani kunci rahasia.</p>
<div class="acts"><a class="btn sm" href="{tabq}">Selesai</a>{remove}</div></section>"""

    # ---- daftar komputer
    rows, rgroups, routdated = [], {}, {}
    for d in by_name(CFG["devices"]):
        if dev_kind(d) != kind:
            continue
        has_agent = bool(d.get("agent_secret"))
        tag = agent_badge(d)
        v = d.get("agent_version")
        upd = (f'<form method="post" action="/devices/agent-update">{hidden(csrf, id=d["id"])}'
               f'<button class="btn sm primary" data-busy="Memperbarui…">Perbarui agen</button></form>'
               if v and MIN_UPDATABLE <= v < template_version() else "")
        g = clean_group(d.get("group"))
        rgroups.setdefault(g, []).append(len(rows))
        routdated[g] = routdated.get(g, 0) + bool(upd)
        rows.append(f"""<div class="row"><div class="row-main"><b>{E(d['name'])}</b>{tag}
<div class="meta"><span>{E(clean_group(d.get('group')))}</span><span>{E(d['ip'] + '/' + str(d.get('prefix') or 24)) if d.get('ip') else 'IP belum diisi'}</span><span class="mono">{E(d['mac'])}</span></div></div>
<div class="acts"><a class="btn sm" href="/settings?edit={quote(d['id'])}#form-dev">Ubah</a>
<form method="post" action="/devices/test">{hidden(csrf, id=d['id'])}<button class="btn sm" data-busy="Mengetes…" title="Cek ARP, ping, port, dan agen">Tes</button></form>
{upd}<form method="post" action="/devices/agent">{hidden(csrf, id=d['id'])}<button class="btn sm" title="Pasang / pasang ulang agen di komputer ini">{'Pasang ulang' if has_agent else 'Pasang agen'}</button></form>
{del_form('/devices/delete', csrf, d['name'] + ' akan dihapus dari panel. Data di komputer itu tidak terpengaruh.', 'Hapus ' + d['name'] + '?', id=d['id'])}</div></div>""")
    if len(rgroups) > 1:  # dikelompokkan per kategori, bisa dibuka-tutup (sama seperti menu Aplikasi)
        inner = "".join(
            f'<details class="dgrp"><summary><b>{E(g)}</b><span class="mut small">{len(rgroups[g])} komputer'
            + (f' · <span class="tag warn">{routdated[g]} agen perlu diperbarui</span>' if routdated[g] else "")
            + f'</span></summary><div class="list">{"".join(rows[i] for i in rgroups[g])}</div></details>'
            for g in keep_group_order(rgroups))
    else:
        inner = f'<div class="list">{"".join(rows)}</div>'
    listing = (f'<div class="card">{inner}</div>' if rows else
               f'<div class="card empty">{icon("monitor")}<p class="small" style="margin:8px 0 0">Belum ada {KINDS[kind].lower()}. '
               f'Tambahkan lewat skrip, cari di jaringan, atau tambah manual di bawah.</p></div>')

    # ---- form tambah / ubah
    src = ed or {}
    def dv(k, dflt=""):
        if f:
            return E(f.get("f_" + k, dflt))
        v = src.get(k, dflt)
        return E(", ".join(map(str, v)) if isinstance(v, list) else str(v))
    remote = dv("remote_url")
    remote = "" if remote == E(DEFAULT_REMOTE) else remote
    subnet = E(f.get("f_subnet", "")) if f else str(src.get("prefix") or 24) if src else ""
    bcast = dv("broadcast")
    net = dev_network(src) if src and not f else None
    if net and bcast == str(net.broadcast_address):
        bcast = ""  # sama dengan hasil otomatis dari IP + subnet
    adv_open = " open" if (f and any(f.get("f_" + k) for k in ("id", "broadcast", "check_ports", "remote_url"))) else ""
    open_form = " open" if (ed or f or "new" in q) else ""
    title = f"Ubah {E(ed['name'])}" if ed else f"Tambah {KINDS[kind].lower()} manual"
    cur_kind = f.get("f_kind") if f.get("f_kind") in KINDS else (dev_kind(ed) if ed else kind)
    opts = "".join(f'<option value="{k}"' + (" selected" if k == cur_kind else "") + f'>{v}</option>' for k, v in KINDS.items())
    kind_sel = ("" if not ed else f'<label style="max-width:260px">Jenis<select name="set_kind">{opts}</select>'
                f'<span class="hint">Pindahkan ke tab Komputer desktop / Komputer lab.</span></label>')
    form = f"""<form method="post" action="/devices/save">{hidden(csrf, orig=ed['id'] if ed else '')}
<div class="grid">
<label>Nama komputer<input name="name" value="{dv('name')}" required maxlength="60" placeholder="{'mis. LAB1-PC05' if kind == 'lab' else 'mis. PC Tata Usaha'}"></label>
<label>Kategori<input name="group" value="{dv('group', KIND_GROUP[kind])}" list="dl-group" maxlength="40" placeholder="{KIND_GROUP[kind]}">
<span class="hint">Jadi tab di Beranda. Ketik baru atau pilih{', mis. Lab 1' if kind == 'lab' else ', mis. Komputer kantor'}.</span></label>{group_datalist("dl-group", kind)}
</div>
{kind_sel}
<div class="grid">
<label>MAC address<input name="mac" value="{dv('mac')}" required class="mono" placeholder="mis. 3C:7C:3F:12:34:56" autocapitalize="characters" spellcheck="false">
<span class="hint">Dari <span class="mono">ipconfig /all</span>, bagian Ethernet → Physical Address.</span></label>
<label>IP komputer<input name="ip" value="{dv('ip')}" inputmode="decimal" placeholder="mis. 192.168.10.50" spellcheck="false">
<span class="hint">Untuk cek status & agen Matikan. Sebaiknya IP tetap.</span></label>
<label>Subnet<input name="subnet" value="{subnet}" placeholder="24" spellcheck="false">
<span class="hint">Prefix (24) atau netmask (255.255.255.0). Boleh beda subnet dengan panel.</span></label>
</div>
<details class="more"{adv_open}><summary>Pengaturan lanjutan</summary>
<div class="grid">
<label>ID singkat<input name="id" value="{dv('id')}" maxlength="32" placeholder="otomatis dari nama" spellcheck="false"></label>
<label>Alamat WOL tambahan<input name="broadcast" value="{bcast}" placeholder="otomatis dari IP + subnet" spellcheck="false">
<span class="hint">Untuk beda subnet tanpa agen yang hidup, mis. IP ARP-broadcast di MikroTik (lihat README).</span></label>
<label>Port WOL<input name="port" type="number" min="1" max="65535" value="{dv('port', '9')}"></label>
<label>Port untuk cek status<input name="check_ports" value="{dv('check_ports', '')}" placeholder="mis. 3389 (boleh kosong)">
<span class="hint">Status sudah dicek lewat ARP & ping.</span></label>
</div>
<label>Link tombol Buka Remote<input name="remote_url" value="{remote}" placeholder="{DEFAULT_REMOTE}" spellcheck="false">
<span class="hint">Kosongkan untuk memakai Chrome Remote Desktop.</span></label>
</details>
<div class="acts"><button class="btn primary" data-busy="Menyimpan…">{'Simpan perubahan' if ed else 'Tambah komputer'}</button>
{f'<a class="btn quiet" href="{tabq}">Batal</a>' if (ed or f) else ''}</div></form>"""
    form_card = f"""<details class="card" id="form-dev"{open_form} style="padding:0">
<summary style="list-style:none;cursor:pointer;padding:14px 16px;display:flex;align-items:center;gap:8px;font-weight:600">{icon('plus')}{title}</summary>
<div style="padding:0 16px 16px">{form}</div></details>"""

    # ---- daftar tunggu & tambah lewat skrip
    pend = [p for p in CFG.get("pending", []) if dev_kind(p) == kind]
    prow = []
    for p in sorted(pend, key=name_key):
        same = next((d for d in CFG["devices"] if d["mac"] == p["mac"]), None)
        notes = []
        if same:
            notes.append(f'<span class="tag">sudah ada sebagai {E(same["name"])} — data diperbarui</span>')
        if p.get("wifi"):
            notes.append('<span class="tag warn" title="Wake-on-LAN biasanya hanya lewat kabel LAN">Wi-Fi</span>')
        if not p.get("wol"):
            notes.append('<span class="tag warn" title="Aktifkan Wake on Magic Packet manual di Device Manager">WOL Windows belum aktif</span>')
        if not p.get("fast"):
            notes.append('<span class="tag warn">Fast Startup masih aktif</span>')
        t = time.strftime("%d/%m %H:%M", time.localtime(p["time"]))
        name_in = "" if same else (f'<input name="name" value="{E(p["host"])}" maxlength="60" aria-label="Nama komputer" '
                                   f'style="width:180px;padding:6px 8px">')
        if not same:
            notes.insert(0, f'<span class="tag">{E(clean_group(p.get("group")))}</span>')
        prow.append(f"""<div class="row"><div class="row-main"><b>{E(p['host'])}</b> {''.join(notes)}
<div class="meta"><span>{E(p['ip'])}/{p['prefix']}</span><span class="mono">{E(p['mac'])}</span><span>{E(p.get('adapter', ''))}</span><span>daftar {E(t)}</span></div></div>
<div class="acts" style="align-items:center"><form method="post" action="/devices/pending-add" style="display:flex;align-items:center;gap:6px;margin:0">{hidden(csrf, mac=p['mac'])}{name_in}
<button class="btn sm primary">{'Perbarui' if same else 'Tambahkan'}</button></form>
<form method="post" action="/devices/pending-ignore">{hidden(csrf, mac=p['mac'])}<button class="btn sm quiet">Abaikan</button></form></div></div>""")
    pending_card = ""
    if prow:
        all_btn = (f'<form method="post" action="/devices/pending-add">{hidden(csrf, mac="semua")}'
                   f'<button class="btn sm primary">Tambahkan semua ({len(prow)})</button></form>') if len(prow) > 1 else ""
        pending_card = (f'<div class="sec-head" id="pending"><h2>Menunggu ditambahkan <span class="tag warn">{len(prow)}</span></h2>{all_btn}</div>'
                        f'<div class="card" style="border-color:var(--acc)"><div class="list">{"".join(prow)}</div>'
                        f'<p class="mut small" style="margin:12px 0 0">Komputer ini menjalankan skrip pendaftaran. Agennya sudah terpasang dan langsung '
                        f'aktif setelah ditambahkan.</p></div>')
    j = join_active(kind)
    if j:
        cmd = f"irm http://{panel_lan_ip()}:{int(CFG.get('port', 8080))}/join/{j['tok']}.ps1 | iex"
        until = time.strftime("%d/%m/%Y %H:%M", time.localtime(j["exp"]))
        join_body = f"""<ol class="steps"><li>Di komputer client, klik kanan Start lalu pilih <b>Terminal (Admin)</b> / <b>PowerShell (Admin)</b>.</li>
<li>Tempel perintah di bawah lalu tekan Enter.</li>
<li>Komputer muncul di <b>Menunggu ditambahkan</b> di tab <b>{KINDS[kind]}</b>; klik <b>Tambahkan</b>.</li></ol>
<div class="cmd"><input id="joincmd" readonly value="{E(cmd)}" aria-label="Perintah daftar komputer">
<button class="btn" type="button" data-copy="joincmd">{icon('copy')}Salin</button></div>
<p class="mut small" style="margin:10px 0 12px">Perintah khusus <b>{KINDS[kind].lower()}</b>, masuk kategori <b>{E(clean_group(j.get('group')))}</b>. Bisa dipakai di banyak komputer sampai {E(until)}. Skrip mendeteksi nama, IP, subnet dan MAC, menyalakan
pengaturan Wake-on-LAN di Windows, memasang agen, lalu mendaftar ke panel. Komputer baru masuk panel setelah Anda klik Tambahkan.
Wake-on-LAN di BIOS tetap perlu diaktifkan manual.</p>
<div class="acts"><form method="post" action="/devices/join-revoke">{hidden(csrf)}<button class="btn sm quiet danger">Cabut perintah</button></form></div>"""
    else:
        join_body = f"""<p class="small" style="margin:0 0 12px">Jalankan satu perintah di komputer client: nama, IP, subnet dan MAC terdeteksi otomatis,
pengaturan Wake-on-LAN di Windows dinyalakan, agen terpasang, lalu komputer muncul di sini tinggal ditambahkan.</p>
<form method="post" action="/devices/join-new" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin:0">{hidden(csrf)}
<label style="margin:0;flex:0 1 240px">Kategori<input name="group" value="{KIND_GROUP[kind]}" list="dl-jgroup" maxlength="40"></label>{group_datalist("dl-jgroup", kind)}
<button class="btn primary">Buat perintah</button></form>"""
    join_card = f"""<details class="card" id="join"{' open' if j else ''} style="padding:0">
<summary style="list-style:none;cursor:pointer;padding:14px 16px;display:flex;align-items:center;gap:8px;font-weight:600">{icon('plus')}Tambah lewat skrip (otomatis)</summary>
<div style="padding:0 16px 16px">{join_body}</div></details>"""

    # ---- cari komputer beragen di jaringan
    dz = dict(DISCOVERY) if DISCOVERY.get("kind", "lab") == kind else {}
    drows = []
    for r in dz.get("found", []):
        st, ip = r["status"], r["ip"]
        who = E(r.get("host") or ip)
        meta = f'<div class="meta"><span>{E(ip)}/{r.get("prefix") or "?"}</span>' + (f'<span class="mono">{E(r["mac"])}</span>' if r.get("mac") else "") \
               + (f'<span>agen v{r["version"]}</span>' if r.get("version") else "") + "</div>"
        act = ""
        if st == "new":
            tag = '<span class="tag warn">belum di panel</span>'
            act = (f'<form method="post" action="/devices/discover-add" style="display:flex;align-items:center;gap:6px;margin:0">{hidden(csrf, ip=ip)}'
                   f'<input name="name" value="{E(r.get("host") or ip)}" maxlength="60" aria-label="Nama komputer" style="width:170px;padding:6px 8px">'
                   f'<button class="btn sm primary">Tambahkan</button></form>')
        elif st == "ipchange":
            tag = f'<span class="tag warn">{E(r["dev_name"])}: IP berubah dari {E(r["old_ip"] or "-")}</span>'
            act = f'<form method="post" action="/devices/discover-add">{hidden(csrf, ip=ip)}<button class="btn sm primary">Perbarui IP</button></form>'
        elif st == "pending":
            tag = '<span class="tag">di daftar tunggu</span>'
            act = f'<form method="post" action="/devices/discover-add">{hidden(csrf, ip=ip)}<button class="btn sm primary">Tambahkan</button></form>'
        elif st == "known":
            tag = f'<span class="tag ok">sudah di panel: {E(r["dev_name"])}</span>' + (' <span class="tag">agen lama, klik Perbarui agen</span>' if r["how"] == "old" else "")
        elif st == "nokey":
            tag = (f'<span class="tag warn" title="Agen di komputer ini memakai kunci yang tidak dikenal panel">{E(r["dev_name"])}: kunci agen beda</span>')
            act = f'<form method="post" action="/devices/agent">{hidden(csrf, id=r["dev_id"])}<button class="btn sm">Pasang ulang agen</button></form>'
        elif st == "old":
            tag = '<span class="tag">agen versi lama, belum dikenal</span>'
            act = '<span class="mut small">Jalankan skrip <b>Tambah lewat skrip</b> di komputer itu</span>'
        elif st == "foreign":
            tag = '<span class="tag bad" title="Agen hanya menerima IP panel yang tercatat saat dipasang">agen menolak IP panel ini</span>'
            act = '<span class="mut small">IP panel berubah / agen dari panel lain: jalankan skrip daftar ulang</span>'
        else:
            tag = '<span class="tag">MAC tidak terbaca</span>'
        drows.append(f'<div class="row"><div class="row-main"><b>{who}</b> {tag}{meta}</div><div class="acts" style="align-items:center">{act}</div></div>')
    nets_val = ", ".join(dz.get("nets") or default_scan_nets(kind))
    if dz.get("running"):
        status = (f'<p class="small" style="margin:12px 0 0"><span class="spin"></span> Memindai {E(", ".join(dz["nets"]))} '
                  f'({dz.get("total", 0)} alamat)… halaman diperbarui otomatis.</p><script>setTimeout(function(){{location.reload()}},3000)</script>')
    elif dz.get("end"):
        t = time.strftime("%H:%M", time.localtime(dz["end"]))
        n_act = sum(1 for r in dz.get("found", []) if r["status"] in ("new", "ipchange", "pending"))
        status = (f'<p class="small" style="margin:12px 0 8px">Selesai {E(t)}: {len(dz.get("found", []))} agen ditemukan di {E(", ".join(dz["nets"]))}'
                  + (f', <b>{n_act} perlu tindakan</b>' if n_act else "") + "."
                  + (f' <span style="color:var(--err)">{E(dz["error"])}</span>' if dz.get("error") else "") + "</p>"
                  + (f'<div class="list">{"".join(drows)}</div>' if drows else
                     '<p class="mut small" style="margin:0">Tidak ada agen yang menjawab. Pastikan komputernya menyala dan agennya terpasang.</p>'))
    else:
        status = ""
    disc_card = f"""<details class="card" id="discover"{' open' if dz.get('running') or dz.get('end') else ''} style="padding:0">
<summary style="list-style:none;cursor:pointer;padding:14px 16px;display:flex;align-items:center;gap:8px;font-weight:600">{icon('search') if 'search' in ICONS else icon('plus')}Cari komputer beragen di jaringan</summary>
<div style="padding:0 16px 16px"><p class="small" style="margin:0 0 12px">Panel memindai port agen ({AGENT_PORT}) di subnet berikut dan menemukan komputer yang
agennya sudah terpasang: yang belum ada di panel, yang IP-nya berubah, atau yang masih di daftar tunggu. Komputer harus sedang menyala.</p>
<form method="post" action="/devices/discover" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin:0">{hidden(csrf)}
<label style="margin:0;flex:1 1 260px">Subnet<input name="nets" value="{E(nets_val)}" spellcheck="false" placeholder="mis. 192.168.120.0/23">
<span class="hint">Pisahkan dengan koma. Maksimal {DISCOVER_MAX_HOSTS} alamat sekali cari.</span></label>
<label style="margin:0;flex:0 1 200px">Kategori untuk yang baru<input name="group" value="{E(dz.get('group') or KIND_GROUP[kind])}" list="dl-dgroup" maxlength="40"></label>{group_datalist("dl-dgroup", kind)}
<button class="btn primary"{' disabled' if dz.get('running') else ''} data-busy="Memulai…">Cari</button></form>{status}</div></details>"""

    return (agent_card + pending_card + f'<div class="sec-head"><h2>Daftar komputer</h2></div>{listing}' + disc_card + join_card + form_card)


def settings_users(user, csrf, q):
    reset = q.get("reset", [""])[0] or q.get("f_u", [""])[0]
    target = reset if reset in CFG["users"] else ""
    rows = []
    for u, v in sorted(CFG["users"].items()):
        me = ' <span class="tag acc">Anda</span>' if u == user else ""
        if v.get("role") == "admin":
            role = "Admin · semua komputer & server · hanya jaringan sekolah/VPN"
        else:
            acc = v.get("devices", "*")
            role = "Pengguna · " + ("semua komputer" if acc == "*" else f"{len(acc)} komputer" if acc else "belum ada komputer")
        dl = "" if u == user else del_form("/users/delete", csrf, f"{u} tidak bisa masuk ke panel lagi.", f"Hapus pengguna {u}?", u=u)
        rows.append(f"""<div class="row"><div class="row-main"><b>{E(u)}</b>{me}<div class="mut small">{role}</div></div>
<div class="acts"><a class="btn sm" href="/settings?tab=pengguna&reset={quote(u)}#form-user">Ubah</a>{dl}</div></div>""")
    sel = lambda r: " selected" if target and CFG["users"][target].get("role") == r else ""
    # ---- komputer yang boleh diakses (khusus peran Pengguna)
    cur = (CFG["users"].get(target) or {}).get("devices", "*") if target else []
    groups = {}
    for d in by_name(CFG.get("devices", [])):
        groups.setdefault(clean_group(d.get("group")), []).append(d)
    groups = keep_group_order(groups)
    boxes = "".join(
        f'<fieldset style="border:0;padding:0;margin:0 0 10px"><legend class="small" style="font-weight:600;margin-bottom:4px">{E(g)} '
        f'<button type="button" class="btn quiet sm grpall" style="padding:2px 8px;font-size:12px">Centang semua</button></legend>'
        f'<div style="display:flex;flex-wrap:wrap;gap:4px 18px">'
        + "".join(f'<label class="check" style="margin:0"><input type="checkbox" name="dev_{E(d["id"])}" value="1"'
                  f'{" checked" if cur != "*" and d["id"] in cur else ""}><span>{E(d["name"])}</span></label>' for d in ds)
        + '</div></fieldset>' for g, ds in groups.items())
    access = f"""<div id="acc" style="border-top:1px solid var(--line);margin-top:6px;padding-top:12px">
<p style="margin:0 0 8px;font-weight:600">Komputer yang boleh diakses</p>
<label class="check"><input type="checkbox" name="all" value="1" id="accall"{' checked' if cur == '*' else ''}><span>Semua komputer
<span class="hint">Termasuk komputer yang ditambahkan nanti.</span></span></label>
<div id="accl">{boxes or '<p class="mut small">Belum ada komputer.</p>'}</div></div>
<script>(function(){{var r=document.getElementById('role'),a=document.getElementById('acc'),all=document.getElementById('accall'),l=document.getElementById('accl');
function u(){{a.hidden=r.value==='admin';l.style.opacity=all.checked?.45:1;l.querySelectorAll('input').forEach(function(i){{i.disabled=all.checked}})}}
r.onchange=u;all.onchange=u;u();
l.querySelectorAll('.grpall').forEach(function(b){{b.onclick=function(){{var c=b.closest('fieldset').querySelectorAll('input[type=checkbox]'),
on=[].some.call(c,function(i){{return !i.checked}});c.forEach(function(i){{i.checked=on}})}}}})}})()</script>"""
    uname = (f'<label>Nama pengguna<input value="{E(target)}" readonly><input type="hidden" name="u" value="{E(target)}"></label>' if target else
             f'<label>Nama pengguna<input name="u" required pattern="[A-Za-z0-9._\\-]{{3,32}}" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="mis. guru.tik">'
             f'<span class="hint">3–32 karakter: huruf, angka, titik, minus.</span></label>')
    form = f"""<section class="card" id="form-user"><h2>{('Ubah ' + E(target)) if target else 'Tambah pengguna'}</h2>
<form method="post" action="/users/save">{hidden(csrf)}
<div class="grid">{uname}
<label>Peran<select name="role" id="role"><option value="user"{sel('user')}>Pengguna</option><option value="admin"{sel('admin')}>Admin</option></select>
<span class="hint">Pengguna: hanya komputer yang dicentang, boleh dari subdomain. Admin: semua komputer & server, hanya dari jaringan sekolah/VPN.</span></label>
<label>{'Password baru' if target else 'Password'}<input name="p1" type="password" minlength="8"{'' if target else ' required'} autocomplete="new-password">
<span class="hint">{'Kosongkan bila tidak diganti.' if target else 'Minimal 8 karakter.'}</span></label>
<label>Ulangi password<input name="p2" type="password" minlength="8"{'' if target else ' required'} autocomplete="new-password"></label>
</div>{access}<div class="acts"><button class="btn primary" data-busy="Menyimpan…">{'Simpan perubahan' if target else 'Tambah pengguna'}</button>
{'<a class="btn quiet" href="/settings?tab=pengguna">Batal</a>' if target else ''}</div></form></section>"""
    return f'<div class="sec-head"><h2>Daftar pengguna</h2></div><div class="card"><div class="list">{"".join(rows)}</div></div>{form}'


def settings_general(user, csrf, q):
    return f"""<section class="card"><h2>Umum</h2><form method="post" action="/settings/general">{hidden(csrf)}
<label class="check"><input type="checkbox" name="trust_proxy" value="1" {'checked' if CFG.get('trust_proxy') else ''}>
<span>Panel diakses lewat reverse proxy (NPMplus / Nginx)
<span class="hint">Centang jika panel dibuka lewat subdomain di NPMplus, agar IP asli pengunjung tercatat dan pembatasan login bekerja benar.</span></span></label>
<label>IP reverse proxy (opsional)<input name="proxy_ips" value="{E(', '.join(CFG.get('proxy_ips', [])))}" placeholder="mis. 192.168.10.5" spellcheck="false">
<span class="hint">IP container NPMplus. Semua akses dari IP ini dianggap dari luar: hanya akun pengguna yang bisa masuk.
Tanpa diisi pun, akses lewat proxy sudah dikenali dari header X-Forwarded-For.</span></label>
<label style="max-width:220px">Lama sesi login<input name="session_hours" type="number" min="1" max="720" value="{int(CFG.get('session_hours', 12))}">
<span class="hint">Dalam jam (1–720).</span></label>
<label style="max-width:220px">Jeda Hidupkan semua<input name="wake_gap" type="number" min="2" max="300" value="{int(CFG.get('wake_gap', 10))}">
<span class="hint">Detik antar komputer saat tombol Hidupkan semua dipakai (2–300). Makin banyak komputer per jalur listrik, makin besar jedanya.</span></label>
<button class="btn primary" data-busy="Menyimpan…">Simpan</button></form></section>""" + settings_bm(csrf)


def settings_bm(csrf):
    """Sambungan ke Backup Master: status backup tiap VM + notifikasi Telegram lewat bot Backup Master."""
    nt = CFG.get("notify") or {}
    checks = "".join(f'<label class="check"><input type="checkbox" name="n_{k}" value="1" {"checked" if nt.get(k) else ""}><span>{E(v)}</span></label>'
                     for k, v in NOTIFY_EVENTS.items())
    if not bm_ready():
        state = '<p class="mut small">Belum disambungkan.</p>'
    elif BM_STATE.get("error"):
        state = f'<div class="flash err">{icon("alert")}<div>{E(BM_STATE["error"])}</div></div>'
    elif BM_STATE.get("time"):
        state = f'<p class="small" style="color:var(--ok)">Tersambung · {len(BM_STATE.get("apps") or [])} aplikasi · dicek {E(fmt_age(BM_STATE["time"]))}</p>'
    else:
        state = '<p class="mut small">Tersimpan, belum dicek.</p>'
    if BM_STATE.get("notify_error"):
        state += f'<p class="small" style="color:var(--err)">Notifikasi terakhir gagal ({E(fmt_age(BM_STATE.get("notify_time")))}): {E(BM_STATE["notify_error"])}</p>'
    test = (f'<form method="post" action="/settings/bm-test" style="margin-top:8px">{hidden(csrf)}<button class="btn sm" data-busy="Mengirim…">Kirim notifikasi tes</button></form>'
            if bm_ready() else "")
    return f"""<section class="card"><h2>Backup Master &amp; notifikasi</h2>
<p class="mut small" style="margin-top:0">Menampilkan status backup tiap VM di menu Server dan mengirim notifikasi ke Telegram lewat bot Backup Master.
Di <code>.env</code> Backup Master isi <code>BM_API_KUNCI</code> dan <code>BM_API_IP</code> (IP panel ini).</p>{state}
<form method="post" action="/settings/bm">{hidden(csrf)}
<div class="grid"><label>Alamat Backup Master<input name="bm_url" value="{E(CFG.get('bm_url', ''))}" placeholder="http://192.168.10.32" spellcheck="false"></label>
<label>Kunci API<input name="bm_key" type="password" autocomplete="off" placeholder="{'tersimpan — kosongkan bila tidak diganti' if CFG.get('bm_key') else 'isi BM_API_KUNCI'}">
<span class="hint">Kosongkan alamat untuk memutus sambungan.</span></label></div>
<h3 style="margin:12px 0 6px">Kirim notifikasi bila</h3>{checks}
<label style="max-width:240px;margin-top:10px">Cek aplikasi setiap (menit)<input name="health_minutes" type="number" min="0" max="1440" value="{int(CFG.get('health_minutes', 5))}">
<span class="hint">Memeriksa layanan (nginx, PHP-FPM, MariaDB) dan halaman /up aplikasi di tiap VM. 0 = hanya saat Cek &amp; setelah update.</span></label>
<button class="btn primary" data-busy="Menyimpan…">Simpan</button></form>{test}</section>"""


def app_meta(a, osdate="", source=True):
    bits = [a.get("version"), a.get("publisher")]
    if user_installed(a):
        bits.append(f"dipasang di akun {a.get('scope')}")
    elif a.get("kind") != "store":
        bits.append(a.get("scope"))
    if a.get("kind") == "shortcut" and a.get("target"):
        bits.append(a["target"])
    if source:
        bits.append(dict(SOURCES)[app_source(a, osdate)])
    return " · ".join(E(b) for b in bits if b)


def uninstall_form(csrf, dev, a, back=False, label="Uninstall"):
    return (f'<form method="post" action="/apps/uninstall" '
            f'{confirm(a["name"] + " akan di-uninstall dari " + dev["name"] + ". Jika aplikasi sedang dibuka, aplikasi itu akan ditutup.", "Uninstall", "Uninstall " + a["name"] + "?")}>'
            f'{hidden(csrf, dev=dev["id"], app=a["id"], **({"back": back if isinstance(back, str) else dev["id"]} if back else {}))}'
            f'<button class="btn danger sm" data-busy="Menghapus…">{label}</button></form>')


def scan_label(dev_id):
    s = SCANS.get(dev_id)
    if not s:
        return '<span class="mut small">Belum dipindai</span>'
    t = fmt_time(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s["time"])))
    if s.get("error"):
        return f'<span class="small" style="color:var(--err)">{E(s["error"])}</span> <span class="mut small">· {E(t)}</span>'
    return f'<span class="mut small">Dipindai {E(t)} · {len(s.get("apps", []))} aplikasi</span>'


def wallpaper_page(user, csrf, q):
    imgs = CFG.get("wallpapers", [])
    running = WP_JOB.get("running")
    # 1. gambar
    tiles = [f'<label class="wp-tile"><input type="radio" name="src" value="default" checked>'
             f'<span class="wp-thumb wp-def" aria-hidden="true">{icon("monitor")}</span>'
             f'<span class="wp-cap">Bawaan Windows<small>wallpaper asli Windows</small></span></label>']
    del_forms = []
    for w in imgs:
        dim = f"{w['w']}×{w['h']}" if w.get("w") else w["ext"].upper()
        small = " · kecil" if w.get("w") and w["w"] < 1280 else ""
        fid = "del-" + w["id"][:12]
        del_forms.append(f'<form id="{fid}" method="post" action="/wallpaper/delete" hidden '
                         f'{confirm(w["name"] + " dihapus dari pustaka. Wallpaper yang sudah terpasang di komputer tidak berubah.", "Hapus", "Hapus gambar?")}>'
                         f'{hidden(csrf, id=w["id"])}</form>')
        tiles.append(f'<label class="wp-tile"><input type="radio" name="src" value="{E(w["id"])}" data-name="{E(w["name"])}">'
                     f'<span class="wp-thumb" style="background-image:url(/wp/{E(w["id"])}.{w["ext"]})"></span>'
                     f'<span class="wp-cap">{E(w["name"])}<small>{dim}{small}</small></span>'
                     f'<button type="submit" form="{fid}" class="wp-del" aria-label="Hapus {E(w["name"])}" title="Hapus dari pustaka">×</button></label>')
    tiles.append('<label class="wp-tile wp-add" for="wpfile"><span class="wp-thumb"><span class="plus">+</span>Unggah gambar</span>'
                 '<span class="wp-cap"><small>JPG/PNG, maks. 16 MB</small></span></label>')
    upload_form = (f'<form id="wpup" method="post" action="/wallpaper/upload" enctype="multipart/form-data" hidden>{hidden(csrf)}'
                   f'<input type="file" id="wpfile" name="file" accept="image/jpeg,image/png"></form>')
    styles = "".join(f'<option value="{k}">{v}</option>' for k, v in WP_STYLES)
    # 3. komputer
    groups = {}
    for d in by_name(CFG.get("devices", [])):
        groups.setdefault(clean_group(d.get("group")), []).append(d)
    groups = keep_group_order(groups)
    boxes, ready_total = [], 0
    for g, ds in groups.items():
        items = []
        for d in ds:
            v = d.get("agent_version")
            if not (d.get("agent_secret") and d.get("ip")):
                why = '<span class="mut small">belum ada agen</span>'
            elif v and v < WP_MIN_AGENT:
                why = f'<a class="small" href="/settings?edit={quote(d["id"])}">agen v{v}: perbarui dulu</a>'
            else:
                why = ""
            ready_total += not why
            cur = d.get("wallpaper")
            now = ("" if why or not cur else
                   f'<span class="tag {"bad" if wp_flagged(d) else ""}" title="Wallpaper yang disetujui">{E(cur["name"])}{" · diganti" if wp_flagged(d) else ""}</span>')
            items.append(f'<label class="check wp-dev{" off" if why else ""}"><input type="checkbox" name="dev_{E(d["id"])}" value="1"'
                         f'{" disabled" if why else ""}><span>{E(d["name"])} {why}{now}</span></label>')
        boxes.append(f'<fieldset class="wp-grp"><legend>{E(g)} <button type="button" class="lnk grpall">Centang semua</button></legend>'
                     f'<div class="wp-devs">{"".join(items)}</div></fieldset>')
    if not boxes:
        dev_html = '<p class="mut small" style="margin:0">Belum ada komputer. Tambahkan di Pengaturan.</p>'
    elif not ready_total:
        dev_html = "".join(boxes) + ('<p class="small" style="margin:8px 0 0;color:var(--warn)">Belum ada komputer dengan agen versi '
                                     f'{WP_MIN_AGENT}. Klik <b>Perbarui agen</b> di Pengaturan → Komputer.</p>')
    else:
        dev_html = "".join(boxes)
    form = f"""<section class="card"><h2>Ganti wallpaper</h2>
<form method="post" action="/wallpaper/apply" id="wpform" data-confirm="" data-ok="Terapkan" data-title="Terapkan wallpaper?">{hidden(csrf)}
<div class="wp-step"><h3><span>1</span>Pilih gambar</h3><div class="wp-grid">{"".join(tiles)}</div></div>
<div class="wp-step"><h3><span>2</span>Tampilan</h3>
<div class="wp-opts"><label style="margin:0">Posisi gambar<select name="style" id="wpstyle">{styles}</select></label>
<label class="check" style="margin:0"><input type="checkbox" name="lock" value="1" id="wplock"><span>Kunci wallpaper
<span class="hint">Siswa tidak bisa menggantinya. Terapkan tanpa centang ini untuk membuka kunci.</span></span></label></div></div>
<div class="wp-step" id="wpdev"><h3><span>3</span>Pilih komputer {'<button type="button" class="lnk" id="wpall">Centang semua yang siap</button>' if ready_total else ''}</h3>
{dev_html}</div>
<div class="wp-foot"><p class="small mut" id="wpsum" aria-live="polite"></p>
<button class="btn primary" id="wpgo" disabled data-busy="Memulai…">{'Sedang diterapkan…' if running else 'Pilih komputer dulu'}</button></div>
</form>{"".join(del_forms)}{upload_form}</section>"""
    # hasil terakhir
    res = ""
    if WP_JOB:
        names = {d["id"]: d for d in CFG.get("devices", [])}
        items = sorted(WP_JOB.get("results", {}).items(), key=lambda x: (x[1]["ok"], name_key(names.get(x[0]) or {"name": x[0]})))
        ok = sum(1 for _, r in items if r["ok"])
        bad = len(items) - ok
        rows = []
        for i, r in items:
            d = names.get(i) or {"name": i, "id": i}
            fix = (f'<a class="btn sm" href="/settings?edit={quote(d["id"])}">Perbarui agen</a>' if "Perbarui agen" in r["msg"] else "")
            rows.append(f'<div class="row"><div class="row-main"><b>{E(d["name"])}</b> '
                        f'<span class="tag {"ok" if r["ok"] else "bad"}">{"berhasil" if r["ok"] else "gagal"}</span>'
                        f'<div class="small mut">{E(r["msg"])}</div></div><div class="acts">{fix}</div></div>')
        if running:
            head = f'<span class="spin"></span> Sedang diterapkan: <b>{E(WP_JOB["what"])}</b> · {len(items)} komputer selesai…'
        else:
            head = (f'<b>{E(WP_JOB["what"])}</b> · {E(time.strftime("%H:%M", time.localtime(WP_JOB["end"])))} · '
                    f'<span class="tag ok">{ok} berhasil</span>' + (f' <span class="tag bad">{bad} gagal</span>' if bad else ""))
        res = (f'<section class="card" id="wpres"><h2>Hasil penerapan</h2><p class="small" style="margin:0 0 8px">{head}</p>'
               f'<div class="list">{"".join(rows)}</div></section>'
               + ('<script>setTimeout(function(){location.reload()},3000)</script>' if running else ""))
    js = """(function(){
var f=document.getElementById('wpform'),go=document.getElementById('wpgo'),sum=document.getElementById('wpsum');
var up=document.getElementById('wpfile');if(up)up.onchange=function(){if(!up.files.length)return;var t=document.querySelector('.wp-add .wp-thumb');
 if(t)t.innerHTML='<span class="spin"></span>Mengunggah…';document.getElementById('wpup').submit()};
function boxes(){return f.querySelectorAll('#wpdev input[type=checkbox]:not(:disabled)')}
function toggle(list){var on=[].some.call(list,function(i){return !i.checked});list.forEach(function(i){i.checked=on});upd()}
document.querySelectorAll('.grpall').forEach(function(b){b.onclick=function(){toggle(b.closest('fieldset').querySelectorAll('input:not(:disabled)'))}});
var all=document.getElementById('wpall');if(all)all.onclick=function(){toggle(boxes())};
function upd(){var n=f.querySelectorAll('#wpdev input:checked').length,src=f.querySelector('input[name=src]:checked'),
 name=src&&src.value!=='default'?src.dataset.name:'Bawaan Windows',st=document.getElementById('wpstyle'),lk=document.getElementById('wplock').checked;
 var running=go.textContent.indexOf('Sedang')===0;
 go.disabled=!n||running;if(!running)go.textContent=n?'Terapkan ke '+n+' komputer':'Pilih komputer dulu';
 sum.textContent=name+' · '+st.options[st.selectedIndex].text+(lk?' · dikunci':'');
 f.dataset.confirm='Wallpaper "'+name+'" ('+st.options[st.selectedIndex].text.toLowerCase()+(lk?', dikunci':'')+') diterapkan ke '+n+
  ' komputer. Pengguna yang sedang login langsung melihat perubahannya.'}
f.addEventListener('change',upd);upd();
})();"""
    # ---- wallpaper yang diganti / tidak disetujui
    flagged = by_name(d for d in CFG.get("devices", []) if wp_flagged(d))
    watched = [d for d in CFG.get("devices", []) if d.get("wallpaper")]
    drows = []
    for d in flagged:
        c, w = d["wp_check"], d["wallpaper"]
        who = ", ".join(f'{E(b["user"])} → <span class="mono">{E(b["file"])}</span>' + (" (sedang login)" if b["online"] else "") for b in c["bad"][:4])
        more = f" dan {len(c['bad']) - 4} lainnya" if len(c["bad"]) > 4 else ""
        lockmsg = '<div class="small" style="color:var(--err)">Kunci wallpaper terlepas.</div>' if c.get("unlocked") else ""
        drows.append(f'<div class="row"><div class="row-main"><b>{E(d["name"])}</b> <span class="tag bad">diganti</span>'
                     f'<div class="small">Seharusnya <b>{E(w["name"])}</b>. Sekarang: {who}{more}</div>{lockmsg}'
                     f'<div class="mut small">Dicek {E(time.strftime("%H:%M", time.localtime(c["time"])))}</div></div>'
                     f'<div class="acts"><form method="post" action="/wallpaper/restore">{hidden(csrf, id=d["id"])}<button class="btn sm primary" data-busy="Mengembalikan…">Kembalikan</button></form>'
                     f'<form method="post" action="/wallpaper/accept" {confirm("Wallpaper yang sekarang di " + d["name"] + " diterima. Penanda muncul lagi bila diganti lagi.", "Setujui", "Setujui wallpaper ini?")}>'
                     f'{hidden(csrf, id=d["id"])}<button class="btn sm quiet">Setujui</button></form></div></div>')
    last = max([(d.get("wp_check") or {}).get("time", 0) for d in watched] or [0])
    auto = CFG.get("wp_auto_restore")
    ctrl = (f'<div class="wp-mon"><span class="small mut">{len(watched)} komputer dipantau · dicek tiap {WP_CHECK_MIN} menit'
            + (f' · terakhir {E(time.strftime("%H:%M", time.localtime(last)))}' if last else "") + '</span>'
            f'<form method="post" action="/wallpaper/check">{hidden(csrf)}<button class="btn sm" data-busy="Mengecek…">Cek sekarang</button></form>'
            f'<form method="post" action="/wallpaper/auto">{hidden(csrf, on="0" if auto else "1")}<button class="btn sm {"primary" if auto else "quiet"}" '
            f'aria-pressed="{"true" if auto else "false"}" title="Wallpaper yang diganti langsung dipasang ulang saat dicek">Kembalikan otomatis: {"aktif" if auto else "mati"}</button></form></div>')
    if flagged:
        restore_all = (f'<form method="post" action="/wallpaper/restore">{hidden(csrf, id="semua")}'
                       f'<button class="btn sm primary" data-busy="Mengembalikan…">Kembalikan semua ({len(flagged)})</button></form>') if len(flagged) > 1 else ""
        drift = (f'<section class="card" id="wpdrift" style="border-color:color-mix(in srgb,var(--err) 45%,var(--line))">'
                 f'<div class="sec-head" style="margin:0 0 8px"><h2 style="margin:0">Wallpaper tidak sesuai <span class="tag bad">{len(flagged)}</span></h2>{restore_all}</div>'
                 f'<div class="list">{"".join(drows)}</div>{ctrl}</section>')
    elif watched:
        drift = (f'<section class="card" id="wpdrift"><div style="display:flex;gap:8px;align-items:center;margin-bottom:6px">'
                 f'<span class="tag ok">Semua sesuai</span><span class="small">Tidak ada wallpaper yang diganti di komputer yang dipantau.</span></div>{ctrl}</section>')
    else:
        drift = ""
    return shell(user, csrf, "/wallpaper", drift + form + res, q, js)


RULE_MODES = {"report": "Laporkan saja", "auto": "Hapus otomatis", "block": "Blokir (tidak bisa dijalankan)"}


def rule_tags(a, r, sd):
    """Tanda tindakan aturan untuk satu aplikasi di satu komputer."""
    prot = PROTECTED.search(a.get("name", ""))
    if (r.get("auto") or r.get("block")) and prot:
        tag = '<span class="tag">Dilindungi — tindak manual</span>'
    elif r.get("block"):
        tag = '<span class="tag bad">Blokir</span>'
    elif r.get("auto"):
        tag = '<span class="tag bad">Hapus otomatis</span>'
    else:
        tag = '<span class="tag warn">Dilaporkan</span>'
    if a["id"] in (sd.get("failed") or {}):
        tag += ' <span class="tag bad">Gagal dihapus</span>'
    if a["id"] in (sd.get("blocked") or {}):
        n = sd["blocked"][a["id"]]
        tag += (f' <span class="tag bad" title="{n} file .exe ditolak Windows; uninstaller tetap bisa dijalankan">Diblokir</span>' if n
                else ' <span class="tag warn" title="Folder aplikasi tidak ditemukan, jadi tidak ada file yang bisa diblokir">Blokir gagal</span>')
    elif a["id"] in block_wanted_cached(sd):
        tag += ' <span class="tag warn">Menunggu blokir</span>'
    return tag


def block_wanted_cached(sd):
    return set(sd.get("_want", []))


def apps_page(user, csrf, q):
    dev_id = q.get("dev", [""])[0]
    if dev_id:
        dev = next((d for d in CFG["devices"] if d["id"] == dev_id), None)
        if dev:
            return apps_device_page(user, csrf, q, dev)
    agents = by_name(d for d in CFG["devices"] if d.get("agent_secret"))
    if not agents:
        body = (f'<div class="sec-head"><h2>Aplikasi</h2></div><div class="card empty">{icon("monitor")}'
                '<h3 style="margin:8px 0 4px">Belum ada komputer yang dipasangi agen</h3>'
                '<p class="small" style="margin:0 0 14px">Pemindai aplikasi berjalan lewat agen yang sama dengan tombol Matikan.</p>'
                '<a class="btn primary" href="/settings">Buka Pengaturan → Agen</a></div>')
        return shell(user, csrf, "/apps", body, q)

    # --- temuan
    groups = []
    for d in agents:
        items = flagged(d["id"])
        if not items:
            continue
        rows = []
        sd = SCANS.get(d["id"]) or {}
        sd = dict(sd, _want=block_wanted(d["id"]))
        for a, r in items:
            mode = rule_tags(a, r, sd)
            rows.append(f'<div class="row"><div class="row-main"><b>{E(a["name"])}</b> {mode}'
                        f'<div class="mut small">{app_meta(a, sd.get("osdate", ""))}</div></div>{uninstall_form(csrf, d, a)}</div>')
        groups.append(f'<div class="group"><div class="group-head"><h3>{E(d["name"])}</h3>{scan_label(d["id"])}</div>'
                      f'<div class="list">{"".join(rows)}</div></div>')
    if groups:
        finds = f'<div class="card">{"".join(groups)}</div>'
    elif CFG.get("app_rules"):
        finds = (f'<div class="card empty">{icon("check")}<p class="small" style="margin:8px 0 0">'
                 'Tidak ada aplikasi yang cocok dengan aturan di komputer yang sudah dipindai.</p></div>')
    else:
        finds = ('<div class="card empty"><p class="small" style="margin:0">Belum ada aturan. Tambahkan aturan di bawah, '
                 'misalnya <b>roblox</b> atau <b>Google Play Games</b>, agar aplikasi itu ditandai di sini.</p></div>')

    # --- riwayat hapus otomatis
    autos = sorted(((e, d) for d in agents for e in (SCANS.get(d["id"]) or {}).get("auto", [])),
                   key=lambda x: -x[0]["time"])[:8]
    auto_card = ""
    if autos:
        rows = "".join(
            f'<div class="row"><div class="row-main"><b>{E(e["name"])}</b> <span class="mut">di {E(d["name"])}</span>'
            f'<div class="small" style="color:var({"--ok" if e["ok"] else "--err"})">{E(e["msg"])}</div></div>'
            f'<time>{E(fmt_time(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["time"]))))}</time></div>' for e, d in autos)
        auto_card = f'<div class="sec-head"><h2>Hapus otomatis terakhir</h2></div><div class="card log"><div class="list">{rows}</div></div>'

    # --- komputer
    def drow(d):
        return (f'<div class="row"><div class="row-main"><b>{E(d["name"])}</b><div>{scan_label(d["id"])}</div></div>'
                f'<div class="acts"><a class="btn sm" href="/apps?dev={quote(d["id"])}">Lihat aplikasi</a>'
                f'<form method="post" action="/apps/scan">{hidden(csrf, dev=d["id"])}<button class="btn sm" data-busy="Memindai…">Pindai</button></form></div></div>')
    dgroups = {}
    for d in agents:
        dgroups.setdefault(clean_group(d.get("group")), []).append(d)
    if len(dgroups) <= 1:
        drows = f'<div class="list">{"".join(drow(d) for d in agents)}</div>'
    else:  # dikelompokkan per kategori, bisa dibuka-tutup agar halaman tidak panjang
        parts = []
        for g in keep_group_order(dgroups):
            ds = dgroups[g]
            never = sum(1 for d in ds if d["id"] not in SCANS)
            hits = sum(1 for d in ds if flagged(d["id"]))
            info = f'{len(ds)} komputer' + (f' · {never} belum dipindai' if never else "") \
                   + (f' · <span class="tag warn">{hits} cocok aturan</span>' if hits else "")
            parts.append(f'<details class="dgrp"><summary><b>{E(g)}</b><span class="mut small">{info}</span></summary>'
                         f'<div class="list">{"".join(drow(d) for d in ds)}</div></details>')
        drows = "".join(parts)
    others = len(CFG["devices"]) - len(agents)
    note = f'<p class="foot">{others} komputer belum dipasangi agen sehingga tidak ikut dipindai.</p>' if others else ""

    # --- aturan
    counts = {}
    for d in agents:
        for a in (SCANS.get(d["id"]) or {}).get("apps", []):
            r = match_rule(a)
            if r:
                c = counts.setdefault(r["id"], [0, set()])
                c[0] += 1
                c[1].add(d["id"])
    rrows = []
    for r in CFG.get("app_rules", []):
        c = counts.get(r["id"], [0, set()])
        cur = "block" if r.get("block") else "auto" if r.get("auto") else "report"
        mode = {"block": '<span class="tag bad">Blokir</span>', "auto": '<span class="tag bad">Hapus otomatis</span>',
                "report": '<span class="tag warn">Dilaporkan</span>'}[cur]
        opts = "".join(f'<option value="{k}"{" selected" if k == cur else ""}>{v}</option>' for k, v in RULE_MODES.items())
        warn = (f"Tindakan aturan '{r['pattern']}' akan diubah. Hapus otomatis langsung meng-uninstall aplikasi yang cocok "
                "tanpa konfirmasi; Blokir langsung menutup aplikasinya dan Windows menolak menjalankannya.")
        tform = (f'<form method="post" action="/apps/rules/toggle" class="inline rmode" {confirm(warn, "Ubah", "Ubah tindakan?")}>'
                 f'{hidden(csrf, rid=r["id"])}<select name="mode" aria-label="Tindakan aturan {E(r["pattern"])}">{opts}</select>'
                 f'<button class="btn sm">Ubah</button></form>')
        rrows.append(f'<div class="row"><div class="row-main"><b class="mono">{E(r["pattern"])}</b> {mode}'
                     f'<div class="mut small">Cocok {c[0]} aplikasi di {len(c[1])} komputer</div></div>'
                     f'<div class="acts">{tform}{del_form("/apps/rules/delete", csrf, "Aturan " + r["pattern"] + " akan dihapus. Aplikasi yang sudah terpasang tidak terpengaruh.", "Hapus aturan?", rid=r["id"])}</div></div>')
    rules_list = f'<div class="list">{"".join(rrows)}</div>' if rrows else ''  # kosong: kartu "Cocok dengan aturan" sudah menjelaskan
    rule_style = ' style="margin-top:16px;padding-top:14px;border-top:1px solid var(--line)"' if rrows else ""
    rule_form = f"""<form method="post" action="/apps/rules/add"{rule_style}>{hidden(csrf)}
<div class="inline"><label>Nama aplikasi<input name="pattern" required maxlength="80" placeholder="mis. roblox" spellcheck="false"></label>
<label style="flex:0 1 240px">Tindakan<select name="mode"><option value="report">Laporkan saja</option><option value="auto">Hapus otomatis</option><option value="block">Blokir (tidak bisa dijalankan)</option></select></label>
<button class="btn primary" style="margin-bottom:1px">Tambah aturan</button></div>
<p class="mut small" style="margin:8px 0 0">Tanpa tanda <span class="mono">*</span> berarti "nama mengandung". Huruf besar/kecil tidak dibedakan.
Contoh: <span class="mono">roblox</span>, <span class="mono">Google Play Games</span>, <span class="mono">*minecraft*</span>.
Aplikasi sistem (Windows, driver, .NET, Visual C++, Office, Edge) tidak pernah dihapus atau diblokir otomatis.<br>
<b>Blokir</b>: semua .exe di folder aplikasi ditolak Windows (uninstaller tetap boleh jalan), cocok untuk aplikasi yang harus
di-uninstall manual. <b>Hapus otomatis</b> juga memblokir aplikasi yang gagal dihapus. Butuh agen versi 11.</p></form>"""
    interval = f"""<form method="post" action="/apps/interval" class="inline" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--line)">{hidden(csrf)}
<label style="flex:0 1 260px">Pindai otomatis setiap (menit)<input name="minutes" type="number" min="0" max="1440" value="{int(CFG.get('scan_minutes', 60))}"></label>
<label class="check" style="flex:0 1 auto;align-self:center"><input type="checkbox" name="boot" value="1"{" checked" if CFG.get("scan_on_boot", True) else ""}> Pindai juga setiap komputer baru menyala</label>
<button class="btn">Simpan</button></form><p class="mut small" style="margin:6px 0 0">0 = tanpa jadwal (hanya saat tombol Pindai diklik{" dan saat komputer baru menyala" if CFG.get("scan_on_boot", True) else ""}).
Komputer yang baru menyala dipindai sekitar 1–2 menit setelah agennya siap.</p>"""

    body = f"""<div class="sec-head"><h2>Cocok dengan aturan</h2>
<form method="post" action="/apps/scan">{hidden(csrf, dev='semua')}<button class="btn sm" data-busy="Memulai…">Pindai semua sekarang</button></form></div>
{finds}{auto_card}
<div class="sec-head"><h2>Aturan</h2></div><div class="card">{rules_list}{rule_form}</div>
<div class="sec-head"><h2>Komputer</h2></div><div class="card">{drows}{interval}</div>{note}"""
    return shell(user, csrf, "/apps", body, q)


def apps_device_page(user, csrf, q, dev):
    s = SCANS.get(dev["id"]) or {}
    apps, osdate = s.get("apps", []), s.get("osdate", "")
    failed = s.get("failed") or {}
    groups = {k: [] for k, _ in SOURCES}
    sdw = dict(s, _want=block_wanted(dev["id"]))
    for a in apps:
        r = match_rule(a)
        tag = ""
        if r:
            tag = " " + rule_tags(a, r, sdw)
        elif a["id"] in failed:
            tag += ' <span class="tag bad">Gagal dihapus</span>'
        if user_installed(a):
            tag += ' <span class="tag acc">Dipasang sendiri</span>'
        if a.get("kind") == "shortcut":
            tag += ' <span class="tag warn" title="Tidak terdaftar di daftar aplikasi Windows; ditemukan dari pintasan Start menu (portable / dipasang tanpa installer)">hanya dari pintasan</span>'
        pat = rule_pattern_for(a)
        mk = "" if r else (f'<form method="post" action="/apps/rules/add">{hidden(csrf, pattern=pat, mode="report", dev=dev["id"])}'
                           f'<button class="btn quiet sm" title="Tandai aplikasi ini di semua komputer: aturan &quot;{E(pat)}&quot;">Jadikan aturan</button></form>')
        groups[app_source(a, osdate)].append(
            f'<div class="row" data-name="{E((a.get("name","") + " " + (a.get("publisher") or "")).lower())}">'
            f'<div class="row-main"><b>{E(a["name"])}</b>{tag}<div class="mut small">{app_meta(a, osdate, source=False)}</div></div>'
            f'<div class="acts">{mk}{uninstall_form(csrf, dev, a, back=True)}</div></div>')
    hints = {"luar": "Dipasang dari installer di luar Store — paling perlu diperiksa. Label <b>Dipasang sendiri</b> berarti terpasang di satu akun tanpa hak admin.",
             "store": "Dipasang dari Microsoft Store oleh pengguna.",
             "bawaan": "Ikut Windows atau pabrikan komputer: aplikasi sistem, driver, runtime. Biasanya tidak perlu dihapus."}
    if not dev.get("agent_secret"):
        content = '<div class="card empty"><p class="small" style="margin:0">Komputer ini belum dipasangi agen. Buka Pengaturan → Agen.</p></div>'
    elif not s:
        content = '<div class="card empty"><p class="small" style="margin:0">Belum pernah dipindai. Klik <b>Pindai sekarang</b> saat komputer menyala.</p></div>'
    else:
        tabs = "".join(f'<a href="#g-{k}" data-g="{k}"{" aria-current=page" if k == "luar" else ""}>{t} <span class="mut">{len(groups[k])}</span></a>'
                       for k, t in SOURCES)
        none = '<p class="mut small" style="margin:0">Tidak ada.</p>'
        secs = "".join(
            f'<section class="grp" id="g-{k}"{"" if k == "luar" else " hidden"}><h3 class="grp-t" hidden style="margin:0 0 8px">{dict(SOURCES)[k]}</h3>'
            f'<p class="mut small grp-h" style="margin:0 0 10px">{hints[k]}</p>'
            f'<div class="card"><div class="list">{"".join(groups[k]) or none}</div></div></section>'
            for k, _ in SOURCES)
        content = (f'<nav class="tabs" aria-label="Kelompok aplikasi">{tabs}</nav>'
                   f'<div class="search"><input id="q" type="search" placeholder="Cari di semua kelompok…" aria-label="Cari aplikasi"></div>{secs}')
    js = """(function(){
var tabs=document.querySelectorAll('.tabs a[data-g]'),q=document.getElementById('q');
function show(g){tabs.forEach(function(t){t.toggleAttribute('aria-current',t.dataset.g===g);if(t.dataset.g===g)t.setAttribute('aria-current','page')});
 document.querySelectorAll('.grp').forEach(function(s){s.hidden=s.id!=='g-'+g})}
tabs.forEach(function(t){t.onclick=function(e){e.preventDefault();if(q)q.value='';filter();show(t.dataset.g);history.replaceState(null,'','#g-'+t.dataset.g)}});
if(location.hash.indexOf('#g-')===0)show(location.hash.slice(3));
var none=document.createElement('p');none.className='card empty small';none.textContent='Tidak ada aplikasi yang cocok.';none.hidden=true;
var first=document.querySelector('.grp');if(first)first.parentNode.insertBefore(none,first);
function filter(){var v=q?q.value.trim().toLowerCase():'',total=0;
 document.querySelectorAll('.grp').forEach(function(s){var n=0,firstRow=null;
  s.querySelectorAll('.row').forEach(function(r){var m=!v||r.dataset.name.indexOf(v)>=0;r.style.display=m?'':'none';r.style.borderTop='';
   if(m){n++;if(!firstRow){firstRow=r}}});
  if(firstRow&&v){firstRow.style.borderTop='0';firstRow.style.paddingTop='0'}else if(firstRow){firstRow.style.paddingTop=''}
  s.querySelector('.grp-t').hidden=!v;s.querySelector('.grp-h').hidden=!!v;
  if(v)s.hidden=n===0;total+=n});
 none.hidden=!(v&&total===0);
 if(!v){var cur=document.querySelector('.tabs a[aria-current]');if(cur)show(cur.dataset.g)}}
if(q)q.addEventListener('input',filter);})();"""
    body = f"""<p style="margin:0 0 8px"><a href="/apps" class="small">← Semua komputer</a></p>
<div class="sec-head" style="margin-top:0"><div><h2 style="color:var(--fg);font-size:18px">{E(dev['name'])}</h2>{scan_label(dev['id'])}</div>
<form method="post" action="/apps/scan">{hidden(csrf, dev=dev['id'], back=dev['id'])}<button class="btn primary sm" data-busy="Memindai…">Pindai sekarang</button></form></div>
{content}"""
    return shell(user, csrf, "/apps", body, q, js)


def fmt_age(ts):
    if not ts:
        return "belum pernah"
    return fmt_time(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))


def fmt_uptime(sec):
    try:
        s = int(sec)
    except (TypeError, ValueError):
        return ""
    d, h = s // 86400, s % 86400 // 3600
    return f"menyala {d} hari {h} jam" if d else f"menyala {h} jam {s % 3600 // 60} menit"


def fmt_bytes(n, rate=False):
    if n is None:
        return "?"
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            txt = f"{n:.0f} {u}" if u in ("B", "KB") else f"{n:.1f} {u}".replace(".0 ", " ")
            return txt + ("/s" if rate else "")
        n /= 1024


def spark(points, color, label):
    """Garis kecil 24 jam (nilai 0–100). Celah data (VM mati) memutus garis."""
    pts = [(t, v) for t, v in points if v is not None]
    if len(pts) < 2:
        return ""
    t1 = pts[-1][0]
    t0 = t1 - METRICS_HIST_EVERY * (METRICS_HIST_MAX - 1)
    segs, cur, last_t = [], [], None
    for t, v in pts:
        if t < t0:
            continue
        if last_t and t - last_t > METRICS_HIST_EVERY * 3:
            segs.append(cur); cur = []
        x = 300 * (t - t0) / (t1 - t0)
        cur.append(f"{x:.1f},{36 - 34 * min(100, max(0, v)) / 100:.1f}")
        last_t = t
    segs.append(cur)
    lines = "".join(f'<polyline points="{" ".join(c)}" fill="none" stroke="{color}" stroke-width="1.6" '
                    f'stroke-linejoin="round" vector-effect="non-scaling-stroke"/>' for c in segs if len(c) > 1)
    return f'<svg class="spark" viewBox="0 0 300 38" preserveAspectRatio="none" role="img" aria-label="{E(label)}">{lines}</svg>'


def metrics_html(vm):
    """Blok kinerja server di kartu VM: CPU, RAM, disk, beban, jaringan + grafik 24 jam."""
    vid = vm["id"]
    ver = int(((VMSTATE.get(vid) or {}).get("data") or {}).get("version") or 0)
    with METRICS_LOCK:
        m = json.loads(json.dumps(METRICS.get(vid) or {}))
    last = m.get("last")
    if not last:
        if ver and ver < METRICS_MIN_VERSION:
            body = f'<p class="mut small" style="margin:0">Kinerja server butuh wol-update versi {METRICS_MIN_VERSION} — klik <b>Perbarui wol-update</b>.</p>'
        elif not ver:
            body = '<p class="mut small" style="margin:0">Klik <b>Cek</b> pada VM ini agar panel tahu versi wol-update-nya.</p>'
        else:
            body = '<p class="mut small" style="margin:0">Data kinerja muncul ±1 menit setelah VM terjangkau.</p>'
        return f'<div class="perf" id="perf-{E(vid)}">{body}</div>'
    stale = time.time() - last["time"] > 180
    def meter(name, val, sub, warn=75, bad=90):
        cls = "bad" if val is not None and val >= bad else "warn" if val is not None and val >= warn else ""
        w = 0 if val is None else min(100, val)
        return (f'<div class="meter {cls}"><div class="mtop"><span>{name}</span><b>{"?" if val is None else f"{val:.0f}%"}</b></div>'
                f'<div class="bar"><i style="width:{w:.0f}%"></i></div><div class="mut small">{sub}</div></div>')
    cores = last.get("cores") or 1
    load = last.get("load") or []
    try:  # rata-rata 5 menit: tidak ikut melonjak karena kesibukan sesaat (mis. sesudah update)
        load_pct = round(100 * float(load[1]) / cores)
    except (IndexError, ValueError):
        load_pct = None
    mem = pct(last.get("mem_used"), last.get("mem_total"))
    disk = pct(last.get("disk_used"), last.get("disk_total"))
    swap = (f" · swap {fmt_bytes(last['swap_used'])}" if last.get("swap_total") and last.get("swap_used") else "")
    meters = (meter("CPU", last.get("cpu"), f"{cores} core")
              + meter("RAM", mem, f"{fmt_bytes(last.get('mem_used'))} / {fmt_bytes(last.get('mem_total'))}{swap}")
              + meter("Disk /", disk, f"{fmt_bytes(last.get('disk_used'))} / {fmt_bytes(last.get('disk_total'))}")
              + meter("Beban 5 mnt", load_pct, "load " + " · ".join(load) if load else "load ?", 100, 200))
    net = ""
    if last.get("rx_rate") is not None:
        net = f'Jaringan {E(last.get("net_if", ""))}: ↓ {fmt_bytes(last["rx_rate"], True)} · ↑ {fmt_bytes(last["tx_rate"], True)}'
    hist = m.get("hist") or []
    graph = ""
    if len(hist) >= 2:
        graph = (f'<div class="sparkbox" title="24 jam terakhir, satu titik tiap 5 menit">'
                 f'<div class="sparks">{spark([(h[0], h[1]) for h in hist], "var(--acc)", "Grafik CPU 24 jam")}'
                 f'{spark([(h[0], h[2]) for h in hist], "var(--warn)", "Grafik RAM 24 jam")}</div>'
                 f'<div class="mut small sparkleg"><span><i style="background:var(--acc)"></i>CPU</span>'
                 f'<span><i style="background:var(--warn)"></i>RAM</span><span>{"24 jam" if len(hist) >= METRICS_HIST_MAX else f"{len(hist) * 5} menit"} terakhir</span></div></div>')
    when = ("data lama — VM tidak terjangkau sejak " + fmt_age(last["time"])) if stale else "diperbarui " + fmt_age(last["time"])
    return (f'<div class="perf{" stale" if stale else ""}" id="perf-{E(vid)}"><div class="meters">{meters}</div>{graph}'
            f'<div class="mut small">{net}{" · " if net else ""}{E(when)}</div></div>')


SEC_TAG = ' <span class="tag bad">keamanan</span>'


def job_failure(vm_id, app_dir=""):
    """Baris error pertama di log pekerjaan VM (+ baris lanjutannya) dan saran bila penyebabnya dikenali."""
    try:
        with open(vm_log_path(vm_id), encoding="utf-8", errors="replace") as f:
            lines = f.read()[-60000:].splitlines()
    except OSError:
        return "", ""
    for i, line in enumerate(lines):
        if re.match(r"\s*(error|fatal|E)\s*:", line, re.I):
            follow = [l.strip() for l in lines[i + 1:i + 4] if l.startswith(("\t", "  "))]
            reason = " ".join([line.strip()] + follow)
            hint = ""
            if "would be overwritten by merge" in line:
                hint = (f"File lokal di VM bentrok dengan versi baru di repo. Singkirkan dulu lewat Terminal: "
                        f"cd {app_dir or '/var/www/APLIKASI'} && mv {' '.join(follow) or 'NAMA_FILE'} /root/ "
                        f"— lalu klik Update aplikasi lagi.")
            return reason[:300], hint
    return "", ""


def servers_page(user, csrf, q):
    vms = CFG.get("vms", [])
    install_card = ""
    vid, vtok = q.get("install", [""])[0], q.get("tok", [""])[0]
    ivm = next((v for v in vms if v["id"] == vid), None)
    if ivm and vtok in VM_TOKENS and VM_TOKENS[vtok][1] > time.time():
        try:
            panel = f"http://{local_ip_for(ivm['host'])}:{int(CFG.get('port', 8080))}"
        except OSError:
            panel = "http://IP-PANEL:8080"
        cmd = f"curl -fsSL {panel}/vm/{vtok}.sh | bash"
        install_card = f"""<section class="card" id="install" style="border-color:var(--acc)">
<h2>Sambungkan {E(ivm['name'])} ke panel</h2>
<ol class="steps"><li>Buka konsol VM <b>{E(ivm['name'])}</b> (Proxmox → VM → Console, atau SSH) dan masuk sebagai <b>root</b> (<span class="mono">sudo -i</span>).</li>
<li>Salin perintah di bawah, tempel, lalu tekan Enter.</li>
<li>Setelah muncul <b>Berhasil</b>, klik <b>Cek</b> pada VM ini.</li></ol>
<div class="cmd"><input id="vmcmd" readonly value="{E(cmd)}" aria-label="Perintah pasang"><button class="btn" type="button" data-copy="vmcmd">{icon('copy')}Salin</button></div>
<p class="mut small" style="margin:10px 0 12px">Perintah berlaku 15 menit. Panel hanya bisa menjalankan <span class="mono">wol-update</span> (cek, update OS, update aplikasi, reboot)
di VM ini, hanya dari IP panel. Folder aplikasi dideteksi otomatis dari <span class="mono">/var/www/*/deploy/update.sh</span>
dan bisa diubah di <span class="mono">/etc/wol-update.conf</span>.</p>
<a class="btn sm" href="/servers">Selesai</a></section>"""

    cards = []
    for vm in vms:
        st = VMSTATE.get(vm["id"]) or {}
        d = st.get("data") or {}
        job = VM_JOBS.get(vm["id"])
        running = vm_job_running(vm["id"])
        vid_e = E(vm["id"])
        # status ringkas
        tags = []
        if st.get("error"):
            tags.append(f'<span class="tag bad">{E(st["error"])}</span>')
        if st.get("error") == HOSTKEY_MSG and not running:
            install_box_pre = (f'<form method="post" action="/servers/new-host" style="margin-top:8px" '
                               f'{confirm("Kunci host lama " + vm["host"] + " dilupakan, lalu perintah pasang wol-update untuk VM baru ini ditampilkan. Lakukan hanya bila VM di IP ini memang baru dibuat ulang (bukan disusupi).", "Pakai VM baru", "VM " + vm["name"] + " dibuat ulang?")}>'
                               f'{hidden(csrf, id=vm["id"])}<button class="btn sm primary">Pakai VM baru</button></form>')
        else:
            install_box_pre = ""
        if d:
            up = int(d.get("upgradable") or 0)
            sec = int(d.get("security") or 0)
            if up:
                tags.append(f'<span class="tag {"bad" if sec else "warn"}">{up} pembaruan OS' + (f" · {sec} keamanan" if sec else "") + "</span>")
            else:
                tags.append('<span class="tag ok">OS terbaru</span>')
            if d.get("app"):
                b = d.get("app_behind", "?")
                if b not in ("0", "?"):
                    tags.append(f'<span class="tag warn">{E(b)} commit baru</span>')
                elif b == "0":
                    tags.append('<span class="tag ok">Kode terbaru</span>')
            hv, tv = int(d.get("version") or 0), vm_template_version()
            if hv and hv < tv:
                tags.append(f'<span class="tag warn">wol-update v{hv} · ada v{tv}</span>' if hv >= VM_SELF_UPDATE_MIN else
                            f'<span class="tag warn" title="Versi ini belum bisa memperbarui dirinya">wol-update v{hv} · Lainnya → Pasang ulang sekali</span>')
            if time.time() - st.get("rebooting", 0) < 900:
                tags.insert(0, '<span class="pill wait"><span class="dot"></span><span>Sedang restart… menunggu VM kembali</span></span>')
            elif time.time() - st.get("rechecking", 0) < 300 and not running:
                tags.insert(0, '<span class="pill wait" data-cepat="1"><span class="dot"></span><span>Memperbarui status…</span></span>')
            elif d.get("reboot") == "1":
                tags.append('<span class="tag bad">Perlu reboot</span>')
            if d.get("apt_error"):
                tags.append(f'<span class="tag bad" title="{E(d["apt_error"])}">apt gagal</span>')
            if d.get("app_error"):
                tags.append(f'<span class="tag bad" title="{E(d["app_error"])}">git fetch gagal</span>')
        tags += vm_status_tags(vm)
        cab = check_all_badge(vm["id"])
        if cab:
            tags.insert(0, cab)
        agt = agent_summary_tag(vm["id"])
        if agt:
            tags.append(agt)
        meta = [E(vm["host"])]
        if d.get("os"):
            meta.append(E(d["os"]))
        if d.get("uptime"):
            meta.append(fmt_uptime(d["uptime"]))
        if d.get("disk"):
            meta.append(f"disk {E(d['disk'])}")
        app_line = ""
        if d.get("app"):
            h = d.get("app_head") or {}
            app_line = (f'<div class="mut small">Aplikasi <span class="mono">{E(d["app"])}</span> · {E(d.get("app_branch", ""))} @ '
                        f'<span class="mono">{E(h.get("hash", "?"))}</span> {E(h.get("msg", ""))[:70]}</div>')
        elif d:
            app_line = '<div class="mut small">Belum terdeteksi aplikasi dengan deploy/update.sh — hanya update OS. Aplikasi dipasang manual? Klik Perbarui wol-update (v9 mendeteksinya sendiri), lalu Cek.</div>'

        # tombol
        def act(action, label, cls, text, title):
            dis = " disabled" if running else ""
            return (f'<form method="post" action="/servers/run" {confirm(text, label, title)}>{hidden(csrf, id=vm["id"], action=action)}'
                    f'<button class="btn sm {cls}"{dis}>{label}</button></form>')
        btns = [f'<form method="post" action="/servers/check">{hidden(csrf, id=vm["id"])}'
                f'<button class="btn sm" data-busy="Mengecek…"{" disabled" if running else ""}>Cek</button></form>',
                f'<form method="post" action="/servers/agent-check">{hidden(csrf, id=vm["id"])}'
                f'<button class="btn sm" data-busy="Mengecek…" title="Periksa SSH, agen wol-update, kunci terminal, dan aplikasi"'
                f'{" disabled" if running or vm["id"] in AGENT_RUNNING else ""}>Cek agen</button></form>']
        if d:
            up = int(d.get("upgradable") or 0)
            btns.append(act("os-upgrade", "Update OS", "primary" if up else "",
                            f"apt-get upgrade akan dijalankan di {vm['name']}" + (f" ({up} paket)." if up else ".") +
                            " Layanan yang paketnya diperbarui bisa restart sebentar.", f"Update OS {vm['name']}?"))
            if d.get("app") and d.get("app_script") == "1":
                b = d.get("app_behind", "?")
                btns.append(act("app-update", "Update aplikasi", "primary" if b not in ("0", "?") else "",
                                f"deploy/update.sh akan dijalankan: backup database, mode pemeliharaan, git pull, composer, migrasi, "
                                f"lalu aplikasi aktif lagi. Aplikasi tidak bisa diakses selama ±1 menit." + backup_note(vm), f"Update aplikasi di {vm['name']}?"))
        more_btns = []
        if d and VM_SELF_UPDATE_MIN <= int(d.get("version") or 0) < vm_template_version():
            btns.append(act("self-update", "Perbarui wol-update", "primary",
                            f"{vm['name']} akan mengunduh wol-update versi {vm_template_version()} dari repo resmi di GitHub, "
                            "lalu menggantikan versi lama.", f"Perbarui wol-update di {vm['name']}?"))
        if d:
            (btns if d.get("reboot") == "1" else more_btns).append(
                act("reboot", "Reboot", "danger" if d.get("reboot") == "1" else "quiet",
                    f"{vm['name']} akan restart 1 menit lagi. Aplikasi di VM ini tidak bisa diakses selama restart.", f"Reboot {vm['name']}?"))
        if vm.get("terminal"):
            btns.insert(1, f'<a class="btn sm" href="/terminal?vm={quote(vm["id"])}">Terminal</a>')
            more_btns.append(f'<form method="post" action="/servers/terminal" {confirm("Panel tidak lagi bisa membuka terminal ke " + vm["name"] + ". Jalankan perintah pasang yang muncul di VM itu untuk mencabut kunci terminalnya.", "Cabut", "Cabut izin terminal?")}>'
                        f'{hidden(csrf, id=vm["id"])}<button class="btn sm quiet">Cabut terminal</button></form>')
        else:
            more_btns.append(f'<form method="post" action="/servers/terminal" {confirm("Panel akan bisa membuka shell root ke " + vm["name"] + " dari jaringan sekolah. Setelah ini jalankan perintah pasang yang muncul di VM itu.", "Izinkan", "Izinkan terminal?")}>'
                        f'{hidden(csrf, id=vm["id"])}<button class="btn sm quiet">Izinkan terminal</button></form>')
        more_btns.append(f'<form method="post" action="/servers/install">{hidden(csrf, id=vm["id"])}<button class="btn sm quiet">Pasang ulang</button></form>')
        more_btns.append(f'<a class="btn sm quiet" href="/servers?edit={quote(vm["id"])}#form-vm">Ubah</a>')
        more_btns.append(del_form("/servers/delete", csrf, f"{vm['name']} dihapus dari panel. Akses SSH panel di VM tetap ada sampai dihapus dari /root/.ssh/authorized_keys.",
                                  f"Hapus {vm['name']}?", id=vm["id"]))
        btns.append(f'<details class="menu push"><summary class="btn sm quiet">Lainnya ▾</summary><div class="menu-pop">{"".join(more_btns)}</div></details>')

        # VM baru & kosong: pasang aplikasi sekolah (hanya bila wol-update melaporkan fresh=1)
        install_box = ""
        if d and not d.get("app") and not running:
            if d.get("fresh") == "1":
                opts = "".join(f'<option value="{E(k)}"{" selected" if h == vm["host"] else ""}>{E(n)} ({E(h)})</option>'
                               for k, n, h in APP_CATALOG)
                install_box = (f'<div style="margin:10px 0 0;padding:12px;border:1px solid var(--line);border-radius:10px;background:var(--acc-soft)">'
                               f'<b>VM ini masih baru dan kosong</b> <span class="mut small">(dibuat {E(d.get("vm_age_days", "?"))} hari lalu)</span>'
                               f'<p class="mut small" style="margin:4px 0 8px">Pasang satu aplikasi sekolah: kode diambil dari GitHub, lalu '
                               f'<span class="mono">deploy/install.sh</span> aplikasinya dijalankan (nginx, PHP, MariaDB, database). ±5–10 menit.</p>'
                               f'<form method="post" action="/servers/install-app" class="inline" '
                               f'{confirm("Aplikasi dipasang di " + vm["name"] + ". Semua admin & user dibuat di Pusat; aplikasi lain menyalin akunnya (bisa login lokal saat Pusat mati). Pusat: buat superadmin pertama lewat Terminal sesudahnya (perintahnya ada di akhir log). Backup Master mencetak kredensial adminnya sendiri di log.", "Pasang", "Pasang aplikasi di " + vm["name"] + "?")}>'
                               f'{hidden(csrf, id=vm["id"])}<label style="flex:0 1 320px">Aplikasi<select name="app">{opts}</select></label>'
                               f'<button class="btn primary" data-busy="Memulai…">Pasang aplikasi</button></form></div>')
            elif int(d.get("version") or 0) < INSTALL_MIN_VERSION and "fresh" not in d:
                tags.append('<span class="tag" title="Menu Pasang aplikasi untuk VM baru butuh wol-update versi 7">Belum ada aplikasi · perbarui wol-update</span>')

        # detail paket & commit
        detail = ""
        if d.get("pkgs") or d.get("commits"):
            pk = "".join(f'<div class="row"><div class="row-main"><b class="mono">{E(p["name"])}</b>'
                         f'{SEC_TAG if p["sec"] else ""}'
                         f'<div class="mut small mono">{E(p["from"])} → {E(p["to"])}</div></div></div>' for p in d.get("pkgs", [])[:100])
            cm = "".join(f'<div class="row"><div class="row-main"><span class="mono">{E(c["hash"])}</span> {E(c["msg"])}'
                         f'<div class="mut small">{E(fmt_age(c["time"]))}</div></div></div>' for c in d.get("commits", []))
            more = f'<p class="mut small">dan {len(d["pkgs"]) - 100} paket lainnya.</p>' if len(d.get("pkgs", [])) > 100 else ""
            detail = (f'<details class="more" style="margin:0"><summary>Rincian pembaruan</summary>'
                      + (f'<h3 style="margin:0 0 6px">Commit baru</h3><div class="list" style="margin-bottom:14px">{cm}</div>' if cm else "")
                      + (f'<h3 style="margin:0 0 6px">Paket OS</h3><div class="list">{pk}</div>{more}' if pk else "")
                      + '</details>')
        # status / log pekerjaan
        lj = st.get("last_job")
        jobline = ""
        if lj and not running:
            ok = lj.get("rc") == 0
            jobline = (f'<div class="small" style="color:var({"--ok" if ok else "--err"})">{E(VM_ACTIONS.get(lj["action"], lj["action"]))} '
                       f'{"berhasil" if ok else "gagal"} · {E(fmt_age(lj.get("end")))} oleh {E(lj.get("by", ""))} · '
                       f'<a href="#" data-log="{vid_e}">lihat log</a></div>')
            reason, hint = ("", "") if ok else job_failure(vm["id"], d.get("app", ""))
            if reason:
                jobline += (f'<div class="flash err" style="margin:8px 0 0">{icon("alert")}<div><span class="mono small">{E(reason)}</span>'
                            + (f'<div class="small" style="margin-top:4px;color:var(--fg)">{E(hint)}</div>' if hint else "") + '</div></div>')
        logbox = (f'<div class="joblog" id="job-{vid_e}" data-vm="{vid_e}" data-running="{"1" if running else "0"}"'
                  f'{"" if running else " hidden"}><div class="small" style="margin-bottom:6px"><b class="jobtitle">'
                  f'{E(VM_ACTIONS.get(job["action"], "") if job else "")}</b> <span class="mut jobstate">{"sedang berjalan…" if running else ""}</span></div>'
                  f'<pre class="log"></pre></div>')
        cards.append(f"""<article class="card dev vm" id="vm-{vid_e}">
<div class="dev-head"><div><h2>{E(vm['name'])}</h2><div class="meta">{' · '.join(meta)}</div>{app_line}
<div class="mut small">Dicek {E(fmt_age(st.get('checked')))}</div></div></div>
<div class="acts">{''.join(tags) or '<span class="tag">Belum dicek</span>'}</div>
{metrics_html(vm)}
{install_box_pre}{jobline}{logbox}{install_box}{detail}{agent_report_html(vm["id"])}
<div class="dev-acts">{''.join(btns)}</div></article>""")

    if not cards:
        cards.append(f'<div class="card empty">{icon("monitor")}<h3 style="margin:8px 0 4px">Belum ada VM</h3>'
                     '<p class="small" style="margin:0">Tambahkan VM aplikasi (Pusat, Jurnal, BK, …) di bawah.</p></div>')
    ed = next((v for v in vms if v["id"] == q.get("edit", [""])[0]), None)
    fv = lambda k, dflt="": E(q[f"f_{k}"][0] if f"f_{k}" in q else str((ed or {}).get(k, dflt)))
    taken = {v["host"] for v in vms}
    quick = [(n, h) for n, h in SCHOOL_VMS if h not in taken] if not ed else []
    quick_html = ('<p class="mut small" style="margin:0 0 10px">Isi cepat: ' + " ".join(
        f'<a class="tag" href="/servers?{E(urlencode({"f_name": n, "f_host": h}))}#form-vm" title="{E(h)}">{E(n)}</a>' for n, h in quick)
        + '</p>') if quick else ""
    add = f"""<details class="card" id="form-vm" style="padding:0"{" open" if not vms or ed or q.get("f_name") else ""}>
<summary style="list-style:none;cursor:pointer;padding:14px 16px;display:flex;align-items:center;gap:8px;font-weight:600">{icon('plus') if not ed else ''}{'Ubah ' + E(ed['name']) if ed else 'Tambah VM'}</summary>
<form method="post" action="/servers/add" style="padding:0 16px 16px">{hidden(csrf, orig=ed['id'] if ed else '')}{quick_html}
<div class="grid"><label>Nama<input name="name" required maxlength="60" placeholder="mis. Jurnal Guru" value="{fv('name')}"></label>
<label>IP / host<input name="host" required maxlength="100" placeholder="mis. 192.168.10.22" spellcheck="false" value="{fv('host')}"></label>
<label>Port SSH<input name="port" type="number" min="1" max="65535" value="{fv('port', '22')}"></label></div>
<div class="acts"><button class="btn primary" data-busy="Menyimpan…">{'Simpan perubahan' if ed else 'Tambah VM'}</button>
{'<a class="btn quiet" href="/servers">Batal</a>' if ed else ''}</div></form></details>"""
    interval = f"""<form method="post" action="/servers/interval" class="inline" style="margin-top:4px">{hidden(csrf)}
<label style="flex:0 1 260px">Cek otomatis setiap (jam)<input name="hours" type="number" min="0" max="168" value="{E(str(CFG.get('vm_check_hours', 6)))}"></label>
<button class="btn">Simpan</button></form><p class="mut small" style="margin:6px 0 0">0 = hanya saat tombol Cek diklik. Update tetap dijalankan manual.</p>"""
    plans = [(vm, vm_update_plan(vm)) for vm in vms if not vm_job_running(vm["id"])]
    plans = [(vm, st) for vm, st in plans if st]
    upd_all = ""
    if plans:
        lines = "; ".join(f"{vm['name']}: " + ", ".join(VM_ACTIONS[a] for a in st) for vm, st in plans)
        note = " WOL Panel diupdate paling akhir lalu restart sebentar." if any(is_panel_vm(vm) for vm, _ in plans) else ""
        upd_all = (f'<form method="post" action="/servers/update-all" {confirm(lines + "." + note + " Aplikasi yang diupdate tidak bisa diakses ±1 menit.", "Update semua", f"Update {len(plans)} VM?")}>'
                   f'{hidden(csrf)}<button class="btn sm primary" data-busy="Memulai…">Update semua ({len(plans)})</button></form>')
    head = (f'<div class="sec-head"><h2>Server / VM</h2><div style="display:flex;gap:8px;flex-wrap:wrap">{upd_all}'
            f'<form method="post" action="/servers/check">{hidden(csrf, id="semua")}'
            f'<button class="btn sm" data-busy="Memulai…">Cek semua</button></form>'
            f'<form method="post" action="/servers/agent-check">{hidden(csrf, id="semua")}'
            f'<button class="btn sm" data-busy="Memulai…" title="Periksa agen di semua server">Cek agen semua</button></form></div></div>') if vms else '<div class="sec-head"><h2>Server / VM</h2></div>'
    js = """(function(){
function poll(box){var id=box.dataset.vm,pre=box.querySelector('pre'),state=box.querySelector('.jobstate');
 fetch('/api/vmjob?id='+encodeURIComponent(id),{cache:'no-store'}).then(function(r){return r.json()}).then(function(j){
  var atBottom=pre.scrollTop+pre.clientHeight>=pre.scrollHeight-20;pre.textContent=j.log||'';if(atBottom)pre.scrollTop=pre.scrollHeight;
  if(j.title)box.querySelector('.jobtitle').textContent=j.title;
  if(j.running){state.textContent='sedang berjalan…';setTimeout(function(){poll(box)},2000)}
  else if(box.dataset.running==='1'){state.textContent=j.rc===0?'selesai':'gagal (kode '+j.rc+')';setTimeout(function(){location.reload()},1000)}
 }).catch(function(){setTimeout(function(){poll(box)},4000)})}
document.querySelectorAll('.joblog[data-running="1"]').forEach(poll);
if(document.querySelector('.vm .pill.wait'))setTimeout(function(){if(!document.querySelector('details.menu[open],dialog[open]'))location.reload()},document.querySelector('.vm .pill.wait[data-cepat]')?4000:15000);
document.addEventListener('click',function(e){document.querySelectorAll('details.menu[open]').forEach(function(m){if(!m.contains(e.target))m.open=false})});
document.querySelectorAll('[data-log]').forEach(function(a){a.onclick=function(e){e.preventDefault();
 var b=document.getElementById('job-'+a.dataset.log);b.hidden=!b.hidden;if(!b.hidden)poll(b)}});
// kinerja server: perbarui tiap 30 detik selama halaman dilihat
setInterval(function(){if(document.hidden||!document.querySelector('.perf'))return;
 fetch('/api/vmmetrics',{cache:'no-store'}).then(function(r){return r.json()}).then(function(m){
  for(var id in m){var e=document.getElementById('perf-'+id);if(e)e.outerHTML=m[id]}}).catch(function(){})},30000);
})();"""
    body = install_card + head + check_all_banner() + "".join(cards) + add + f'<div class="card">{interval}</div>'
    return shell(user, csrf, "/servers", body, q, js)


LOG_KINDS = (("app", "Aplikasi (Laravel)"), ("nginx", "Nginx — error"), ("php", "PHP-FPM"), ("sistem", "Sistem — peringatan & error"),
             ("login", "Login SSH"), ("backup", "Backup harian"), ("wol", "Layanan WOL Panel"))
LOG_MIN_VERSION = 10
LOG_ERR = re.compile(r"\b(error|err|crit|critical|alert|emerg|emergency|fatal|failed|gagal|exception)\b", re.I)


def vm_logs(vm, kind, n):
    """Baca bagian akhir satu log di VM lewat 'wol-update logs' (hanya baca, daftar log tetap di VM)."""
    try:
        r = subprocess.run(ssh_cmd(vm, f"logs {kind} {int(n)}"), capture_output=True, text=True, timeout=40)
    except subprocess.TimeoutExpired:
        return None, "Membaca log melebihi 40 detik."
    if r.returncode != 0 or r.stdout.startswith("error="):
        err = ssh_error(r.stderr + r.stdout, r.returncode)
        if "tidak dikenal" in err:
            err = "wol-update di VM ini belum mendukung baca log — klik Perbarui wol-update di menu Server (butuh versi 10)."
        return None, err
    return r.stdout, None


# ------------------------------------------------------- pasang aplikasi jarak jauh (menu Komputer -> Pasang)
# Installer diunggah sekali ke panel; agen tiap komputer mengunduhnya dari panel (jaringan lokal) lalu memasang senyap.
INST_DIR = os.path.join(BASE, "installers")
INST_STATE_PATH = os.environ.get("WOL_INSTALL", os.path.join(BASE, "install.json"))
INST_MIN_AGENT = 15
INST_MAX = 8 * 1024 ** 3         # ukuran installer maksimal
INST_PARALLEL = 4                # komputer yang mengunduh bersamaan (agar jaringan tidak macet)
INST_QUEUE_DAYS = 7              # antrean komputer yang tidak kunjung dinyalakan
INST_LOCK = threading.Lock()
INSTALL = {"jobs": []}
INST_NEXT = {}                   # (job, komputer) -> waktu cek berikutnya untuk komputer yang mati
INST_WAKE = threading.Event()

# jenis installer: (penanda di awal file, nama, perintah senyap bawaan)
INST_KINDS = (
    (b"Inno Setup", "Inno Setup", "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"),
    (b"Nullsoft", "NSIS", "/S"),
    (b".wixburn", "WiX Burn", "/quiet /norestart"),
    (b"Advanced Installer", "Advanced Installer", "/exenoui /qn /norestart"),
    (b"InstallShield", "InstallShield", '/s /v"/qn /norestart"'),
    (b"Squirrel", "Squirrel", "--silent"),
)


def detect_installer(head, ext):
    """(jenis, perintah senyap usulan, yakin?) dari beberapa MB awal file installer."""
    if ext == "msi":
        return "MSI", "", True  # /qn /norestart sudah ditambahkan agen
    for sig, name, args in INST_KINDS:
        if sig in head:
            return name, args, True
    return "Tidak dikenal", "/S", False


def inst_path(it):
    return os.path.join(INST_DIR, f"{it['id']}.{it['ext']}")


def load_install():
    global INSTALL
    try:
        with open(INST_STATE_PATH, encoding="utf-8") as f:
            INSTALL = json.load(f)
        INSTALL.setdefault("jobs", [])
    except (FileNotFoundError, ValueError):
        INSTALL = {"jobs": []}


def save_install():
    tmp = INST_STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(INSTALL, f, ensure_ascii=False)
    os.replace(tmp, INST_STATE_PATH)


INST_ACTIVE = ("mulai", "unduh", "pasang")
INST_DONE = ("ok", "gagal", "batal")
INST_LABEL = {"antre": "antre", "mulai": "memulai", "unduh": "mengunduh", "pasang": "memasang", "ok": "berhasil",
              "gagal": "gagal", "batal": "dibatalkan"}


def job_done(job):
    return all(t["state"] in INST_DONE for t in job["targets"].values())


def inst_busy_devices():
    """Komputer yang sedang menjalankan pemasangan (satu per komputer)."""
    return {did for j in INSTALL["jobs"] for did, t in j["targets"].items() if t["state"] in INST_ACTIVE}


def inst_set(job_id, did, **kw):
    with INST_LOCK:
        job = next((j for j in INSTALL["jobs"] if j["id"] == job_id), None)
        t = job and job["targets"].get(did)
        if not t:
            return None
        old = t["state"]
        t.update(kw, t=int(time.time()))
        if job_done(job) and not job.get("end"):
            job["end"] = int(time.time())
        save_install()
        return old


def inst_start_one(job, did, dev):
    """Kirim perintah pasang ke satu komputer yang sedang hidup."""
    try:
        panel = local_ip_for(dev["ip"])
    except OSError:
        return inst_set(job["id"], did, msg="IP komputer tidak bisa dijangkau")
    payload = {"action": "install", "job": job["id"], "sha256": job["inst"], "ext": job["ext"], "size": job["size"],
               "args": job["args"], "minutes": job["minutes"],
               "url": f"http://{panel}:{int(CFG.get('port', 8080))}/inst/{job['inst']}.{job['ext']}"}
    try:
        r = agent_cmd(dev, job["by"], payload, timeout=30)
    except Exception as e:
        return inst_set(job["id"], did, msg=agent_error(e))
    if r.get("ok"):
        inst_set(job["id"], did, state="mulai", msg="Memulai", pct=None, seen=int(time.time()))
    elif r.get("busy"):
        inst_set(job["id"], did, msg="menunggu pemasangan lain di komputer ini selesai")
    else:
        inst_set(job["id"], did, state="gagal", msg=clean_text(r.get("msg")) or "ditolak agen")
        write_log("otomatis", "pasang-gagal", f"{did}: {job['name']}", "-")


def inst_poll_one(job, did, dev):
    """Tanyakan kemajuan pemasangan ke agen."""
    t = job["targets"][did]
    try:
        r = agent_cmd(dev, job["by"], {"action": "installstatus", "job": job["id"]}, timeout=10)
    except Exception:
        # komputer mati / agen dimulai ulang: tunggu; bila terlalu lama hilang, ulangi dari antrean
        if time.time() - t.get("seen", t["t"]) > 1800:
            inst_set(job["id"], did, state="antre", msg="komputer tidak terjangkau, diulang saat hidup")
        return
    st, now = r.get("state"), int(time.time())
    if st == "ok" or st == "gagal":
        inst_set(job["id"], did, state=st, msg=clean_text(r.get("msg")) or "-", pct=None, seen=now)
        write_log("otomatis", "pasang-berhasil" if st == "ok" else "pasang-gagal", f"{dev['id']}: {job['name']}", "-")
        if st == "ok":  # perbarui daftar aplikasi komputer ini
            threading.Thread(target=lambda: scan_device(dev, "otomatis"), daemon=True).start()
    elif st in INST_ACTIVE and (r.get("running") or int(r.get("age") or 0) < 90):
        inst_set(job["id"], did, state=st, msg=clean_text(r.get("msg")), pct=r.get("pct"), seen=now)
    else:  # proses pasang hilang (komputer dimatikan saat mengunduh) atau status tidak ada
        tries = t.get("tries", 0) + 1
        if tries > 3:
            inst_set(job["id"], did, state="gagal", msg="pemasangan terhenti berkali-kali", tries=tries, seen=now)
        else:
            inst_set(job["id"], did, state="antre", msg="pemasangan terhenti, diulang", tries=tries, seen=now)


def install_tick():
    devs = {d["id"]: d for d in CFG.get("devices", [])}
    now = time.time()
    with INST_LOCK:
        jobs = [json.loads(json.dumps(j)) for j in INSTALL["jobs"] if not job_done(j)]
    polls, starts = [], []
    busy = set()
    for job in jobs:
        for did, t in job["targets"].items():
            if t["state"] in INST_ACTIVE:
                busy.add(did)
    downloading = sum(1 for j in jobs for t in j["targets"].values() if t["state"] in ("mulai", "unduh"))
    for job in jobs:
        for did, t in job["targets"].items():
            dev = devs.get(did)
            if t["state"] in INST_DONE:
                continue
            if not dev or not dev.get("agent_secret") or not dev.get("ip"):
                inst_set(job["id"], did, state="gagal", msg="komputer dihapus / tanpa agen")
            elif t["state"] in INST_ACTIVE:
                polls.append((job, did, dev))
            elif now - job["time"] > INST_QUEUE_DAYS * 86400:
                inst_set(job["id"], did, state="gagal", msg=f"tidak dinyalakan selama {INST_QUEUE_DAYS} hari")
            elif int(dev.get("agent_version") or 0) < INST_MIN_AGENT:
                if t.get("msg") != "agen perlu diperbarui":
                    inst_set(job["id"], did, msg="agen perlu diperbarui")
            elif did not in busy and downloading >= INST_PARALLEL:
                if not t.get("msg"):
                    inst_set(job["id"], did, msg="menunggu giliran unduh")
            elif did not in busy and now >= INST_NEXT.get((job["id"], did), 0):
                INST_NEXT[(job["id"], did)] = now + 20  # komputer mati dicek lagi 20 detik kemudian
                if is_online_cached(dev) and agent_ping(dev)[0]:
                    busy.add(did)
                    downloading += 1
                    starts.append((job, did, dev))
                elif t.get("msg") != "menunggu komputer dihidupkan":
                    inst_set(job["id"], did, msg="menunggu komputer dihidupkan")
    work = [(inst_poll_one, x) for x in polls] + [(inst_start_one, x) for x in starts]
    if work:
        with ThreadPoolExecutor(max_workers=min(16, len(work))) as ex:
            list(ex.map(lambda w: w[0](*w[1]), work))
    for k in [k for k in INST_NEXT if now - INST_NEXT[k] > 3600]:
        INST_NEXT.pop(k, None)
    return bool(jobs)


def install_loop():
    while True:
        try:
            active = install_tick()
        except Exception as e:
            print("pasang aplikasi:", e, file=sys.stderr)
            active = True
        INST_WAKE.wait(3 if active else 30)
        INST_WAKE.clear()


# ------------------------------------------------------- cuplikan layar komputer lab (menu Layar)
SCREEN_MIN_VERSION = 12
SCREEN_CACHE = {}     # id komputer -> (waktu, hasil); beberapa penonton berbagi satu permintaan ke agen
SCREEN_LOCKS = {}
SCREEN_LOCK = threading.Lock()
LAYAR_LOGGED = {}     # pengguna -> waktu pembukaan halaman Layar terakhir yang dicatat


def screen_flag(app, title):
    """Alasan menandai layar: cocok aturan di menu Aplikasi atau kata yang ditandai. '' = tidak ditandai."""
    text = clean_text(f"{app} {title}")
    if not text.strip():
        return ""
    for r in CFG.get("app_rules", []):
        rx = rule_regex(r["pattern"])
        if rx.match(clean_text(title)) or rx.match(clean_text(app)):
            return f"aturan '{r['pattern']}'"
    low = text.lower()
    for w in CFG.get("screen_words", []):
        if w and w.lower() in low:
            return f"kata '{w}'"
    return ""


def screen_of(dev, user, width=480, fast=False):
    """Cuplikan layar terbaru satu komputer lab: {"state": ok|login|tunggu|terkunci|mati|lama|agen|galat, ...}.
    width: lebar gambar (kecil untuk daftar, 1280 untuk tampilan besar); fast: tampilan besar sedang dibuka."""
    if not dev.get("agent_secret"):
        return {"state": "agen", "msg": "Belum dipasangi agen."}
    if int(dev.get("agent_version") or 0) < SCREEN_MIN_VERSION:
        return {"state": "lama", "msg": f"Perbarui agen ke versi {SCREEN_MIN_VERSION}."}
    key = (dev["id"], width)
    with SCREEN_LOCK:
        lk = SCREEN_LOCKS.setdefault(key, threading.Lock())
    with lk:
        hit = SCREEN_CACHE.get(key)
        if hit and time.time() - hit[0] < (0.3 if fast else 1.5):
            return hit[1]
        if not is_online_cached(dev):
            res = {"state": "mati", "msg": "Komputer mati / tidak terjangkau."}
        else:
            try:
                r = agent_cmd(dev, user, {"action": "screen", "w": width, "fast": bool(fast)}, timeout=10)
                res = {k: r.get(k) for k in ("state", "user", "msg", "age", "img", "app", "title", "idle") if r.get(k) is not None}
                res.setdefault("state", "galat")
                for k in ("app", "title"):
                    res[k] = clean_text(str(res.get(k) or ""))[:200]
                flag = screen_flag(res["app"], res["title"])
                if flag:
                    res["flag"] = flag
            except Exception as e:
                res = {"state": "galat", "msg": agent_error(e)}
        SCREEN_CACHE[key] = (time.time(), res)
        return res


LAYAR_JS = r"""(function(){
var tiles=[].slice.call(document.querySelectorAll('.scr')),big=document.getElementById('scrbig'),bigId=null,sum=document.getElementById('scrsum');
var TXT={login:'Belum ada yang login',tunggu:'Menyiapkan…',terkunci:'Layar terkunci',mati:'Mati',lama:'Agen lama',agen:'Tanpa agen',galat:'Gagal'};
function idleTxt(s){s=+s||0;if(s<120)return'';if(s<3600)return'diam '+Math.floor(s/60)+' mnt';return'diam '+Math.floor(s/3600)+' jam '+Math.floor(s%3600/60)+' mnt'}
function actTxt(r){var a=r.app||'',t=r.title||'';if(!a&&!t)return'';
 if(a&&t.length>a.length&&t.slice(-a.length).toLowerCase()===a.toLowerCase())t=t.slice(0,-a.length).replace(/[\s\-–—|:]+$/,'');if(!t||t===a)return a;if(!a)return t;return a+' — '+t}
function fill(box,r){box.querySelector('.scr-u').textContent=r.user||'';
 var ac=box.querySelector('.scr-act');ac.textContent=actTxt(r);ac.title=actTxt(r);
 var id=box.querySelector('.scr-idle');id.textContent=idleTxt(r.idle);
 var fl=box.querySelector('.scr-flag');fl.textContent=r.flag?'Ditandai: '+r.flag:'';fl.hidden=!r.flag}
function show(t,r){var img=t.querySelector('img'),st=t.querySelector('.scr-st');
 t.dataset.state=r.state;t.dataset.flag=r.flag?1:'';t.dataset.idle=+r.idle||0;fill(t,r);
 if(r.img){img.src='data:image/jpeg;base64,'+r.img;img.hidden=false;st.textContent='';}
 else{if(r.state!=='tunggu')img.hidden=true;st.textContent=(TXT[r.state]||r.state)+(r.msg&&r.state!=='mati'?' — '+r.msg:'');}
 summary()}
function summary(){if(!sum)return;var f=0,d=0;tiles.forEach(function(t){if(t.dataset.flag)f++;if(t.dataset.state==='ok'&&+t.dataset.idle>=300)d++});
 sum.innerHTML=(f?'<span class="tag bad">'+f+' ditandai</span> ':'')+(d?'<span class="tag warn">'+d+' diam ≥ 5 menit</span>':'');sum.hidden=!(f||d)}
async function get(id,isBig){var r=await fetch('/api/screen?id='+encodeURIComponent(id)+(isBig?'&big=1':''),{cache:'no-store'});
 if(r.status===401){location='/login';throw 0}return r.json()}
function wait(ms){return new Promise(function(f){setTimeout(f,ms)})}
var i=0;
async function worker(){while(true){
 if(document.hidden||!tiles.length||bigId){await wait(500);continue}  // tampilan besar dibuka: dahulukan yang besar
 var t=tiles[i++%tiles.length];
 if(t.dataset.state==='mati'&&Date.now()-(+t.dataset.at||0)<30000){await wait(50);continue}
 try{show(t,await get(t.dataset.id));t.dataset.at=Date.now()}catch(e){}
 await wait(Math.max(150,3000/tiles.length));}}
for(var k=0;k<Math.min(4,tiles.length);k++)worker();
async function bigLoop(){var me=bigId;while(bigId===me){if(!document.hidden){try{var r=await get(me,true);if(bigId!==me)break;
 var im=big.querySelector('img');if(r.img){im.src='data:image/jpeg;base64,'+r.img;im.hidden=false}
 big.querySelector('.scr-st').textContent=r.img?'':(TXT[r.state]||r.state);fill(big,r);
 big.querySelector('.scr-u').textContent=r.user?'Login: '+r.user:'';}catch(e){}}
 await wait(250)}}
tiles.forEach(function(t){t.onclick=function(){bigId=t.dataset.id;big.querySelector('h2').textContent=t.dataset.name;
 var im=big.querySelector('img'),ti=t.querySelector('img');im.src=ti.src;im.hidden=ti.hidden;
 ['.scr-act','.scr-idle','.scr-flag'].forEach(function(c){var a=t.querySelector(c),b=big.querySelector(c);b.textContent=a.textContent;b.hidden=a.hidden});
 big.showModal();bigLoop()}});
big.addEventListener('close',function(){bigId=null});
big.querySelector('[data-close]').onclick=function(){big.close()};
})();"""


PASANG_JS = r"""(function(){
var csrf=document.querySelector('input[name=csrf]').value;
var fi=document.getElementById('instfile'),box=document.getElementById('instup'),bar=box&&box.querySelector('.bar i'),txt=box&&box.querySelector('.up-txt');
if(fi)fi.onchange=function(){var f=fi.files[0];if(!f)return;
 if(!/\.(exe|msi)$/i.test(f.name)){txt.textContent='File harus .exe atau .msi.';box.dataset.err=1;fi.value='';return}
 if(f.size>MAXSIZE){txt.textContent='File terlalu besar.';box.dataset.err=1;fi.value='';return}
 box.dataset.err='';box.classList.add('busy');fi.disabled=true;
 var x=new XMLHttpRequest();x.open('POST','/pasang/upload');x.setRequestHeader('X-CSRF',csrf);
 x.setRequestHeader('X-File-Name',encodeURIComponent(f.name));x.setRequestHeader('Content-Type','application/octet-stream');
 var t0=Date.now();
 x.upload.onprogress=function(e){if(!e.lengthComputable)return;var p=e.loaded/e.total,s=(Date.now()-t0)/1000,sp=e.loaded/Math.max(s,.1);
  bar.style.width=(p*100).toFixed(1)+'%';
  txt.textContent=(p<1?'Mengunggah '+f.name+' · '+(p*100).toFixed(0)+'% · '+(sp/1048576).toFixed(1)+' MB/s'+
   (p>.02?' · sisa ±'+Math.ceil((e.total-e.loaded)/sp/60)+' mnt':''):'Memeriksa file di server…')};
 x.onload=function(){var r={};try{r=JSON.parse(x.responseText)}catch(e){}
  if(r.go){location=r.go;return}
  box.classList.remove('busy');box.dataset.err=1;fi.disabled=false;fi.value='';txt.textContent=r.msg||('Gagal mengunggah (kode '+x.status+').')};
 x.onerror=function(){box.classList.remove('busy');box.dataset.err=1;fi.disabled=false;fi.value='';txt.textContent='Unggahan terputus. Coba lagi.'};
 x.send(f)};
var f=document.getElementById('instform');
if(f){var go=document.getElementById('instgo');
 function boxes(){return f.querySelectorAll('.wp-devs input[type=checkbox]:not(:disabled)')}
 function toggle(l){var on=[].some.call(l,function(i){return !i.checked});l.forEach(function(i){i.checked=on});upd()}
 f.querySelectorAll('.grpall').forEach(function(b){b.onclick=function(){toggle(b.closest('fieldset').querySelectorAll('input:not(:disabled)'))}});
 function upd(){var n=f.querySelectorAll('.wp-devs input:checked').length,it=f.querySelector('input[name=inst]:checked');
  go.disabled=!n||!it;go.textContent=!it?'Pilih installer dulu':n?'Pasang ke '+n+' komputer':'Pilih komputer dulu';
  if(it)f.dataset.confirm=it.dataset.name+' dipasang senyap di '+n+' komputer. Komputer yang sedang mati dipasang saat dihidupkan (antre sampai '+DAYS+' hari).'}
 f.addEventListener('change',upd);upd()}
var st=document.getElementById('inststat');
if(st&&st.dataset.live){var timer=setInterval(async function(){if(document.hidden)return;
 try{var r=await fetch('/api/pasang',{cache:'no-store'});if(r.status===401){location='/login';return}
  var h=await r.text();var open=[].map.call(st.querySelectorAll('details[open]'),function(d){return d.dataset.job});
  st.innerHTML=h;open.forEach(function(j){var d=st.querySelector('details[data-job="'+j+'"]');if(d)d.open=true});
  if(!st.querySelector('[data-running]'))clearInterval(timer)}catch(e){}},3000)}
})();"""


def pasang_status_html(csrf):
    names = {d["id"]: d for d in CFG.get("devices", [])}
    with INST_LOCK:
        jobs = json.loads(json.dumps(INSTALL["jobs"]))
    if not jobs:
        return '<p class="mut small" style="margin:0">Belum ada pemasangan.</p>'
    out = []
    order = {"unduh": 0, "mulai": 0, "pasang": 1, "antre": 2, "gagal": 3, "batal": 4, "ok": 5}
    for job in reversed(jobs):
        ts = job["targets"]
        cnt = {}
        for t in ts.values():
            cnt[t["state"]] = cnt.get(t["state"], 0) + 1
        running = not job_done(job)
        chips = " ".join(f'<span class="tag {"ok" if k == "ok" else "bad" if k == "gagal" else "warn" if k in INST_ACTIVE else ""}">'
                         f'{v} {INST_LABEL[k]}</span>' for k, v in sorted(cnt.items(), key=lambda kv: order.get(kv[0], 9)))
        rows = []
        for did, t in sorted(ts.items(), key=lambda kv: (order.get(kv[1]["state"], 9), name_key(names.get(kv[0]) or {"name": kv[0]}))):
            d = names.get(did) or {"name": did, "id": did}
            cls = {"ok": "ok", "gagal": "bad", "unduh": "warn", "mulai": "warn", "pasang": "warn"}.get(t["state"], "")
            pct = t.get("pct")
            bar = (f'<span class="bar" title="{pct}%"><i style="width:{max(0, min(100, int(pct)))}%"></i></span>'
                   if t["state"] == "unduh" and pct is not None else "")
            fix = (f' <a class="small" href="/settings?edit={quote(d["id"])}">Perbarui agen</a>'
                   if t.get("msg") == "agen perlu diperbarui" else "")
            rows.append(f'<div class="irow"><b>{E(d["name"])}</b><span class="tag {cls}">{INST_LABEL[t["state"]]}'
                        f'{f" {pct}%" if bar else ""}</span>{bar}<span class="small mut">{E(t.get("msg") or "")}{fix}</span></div>')
        acts = []
        if cnt.get("antre"):
            acts.append(f'<form method="post" action="/pasang/cancel" {confirm("Komputer yang masih antre dibatalkan. Yang sedang dipasang tetap dilanjutkan.", "Batalkan", "Batalkan antrean?")}>'
                        f'{hidden(csrf, job=job["id"])}<button class="btn sm quiet">Batalkan antrean</button></form>')
        if cnt.get("gagal") or cnt.get("batal"):
            acts.append(f'<form method="post" action="/pasang/retry">{hidden(csrf, job=job["id"])}'
                        f'<button class="btn sm">Ulangi yang gagal</button></form>')
        if not running:
            acts.append(f'<form method="post" action="/pasang/forget">{hidden(csrf, job=job["id"])}'
                        f'<button class="btn sm quiet" title="Hapus dari riwayat">Hapus</button></form>')
        when = time.strftime("%d/%m %H:%M", time.localtime(job["time"]))
        out.append(f'<details class="ijob" data-job="{E(job["id"])}"{" open data-running=1" if running else ""}>'
                   f'<summary><span class="ijob-h">{"<span class=spin></span>" if running else ""}<b>{E(job["name"])}</b>'
                   f'<span class="small mut">{when} · {E(job["by"])} · {len(ts)} komputer</span></span><span class="ijob-c">{chips}</span></summary>'
                   f'<div class="ijob-rows">{"".join(rows)}</div><div class="ijob-acts">{"".join(acts)}</div></details>')
    return "".join(out)


def pasang_page(user, csrf, q):
    items = CFG.get("installers", [])
    lib = []
    for it in items:
        warn = "" if it.get("sure") else ' <span class="tag warn" title="Jenis installer tidak dikenali">periksa perintah senyap</span>'
        lib.append(f"""<div class="row inst"><div class="row-main"><b>{E(it["name"])}</b> <span class="tag">{E(it["kind"])}</span>{warn}
<div class="small mut">{E(it["file"])} · {fmt_bytes(it["size"])}</div>
<form method="post" action="/pasang/edit" class="inst-edit">{hidden(csrf, id=it["id"])}
<label>Perintah senyap{' tambahan' if it["ext"] == "msi" else ''}<input name="args" value="{E(it["args"])}" maxlength="300"
 placeholder="{'kosongkan bila tidak perlu' if it['ext'] == 'msi' else 'mis. /S'}"></label>
<label class="sm-in">Batas waktu<span class="unit"><input name="minutes" type="number" min="5" max="180" value="{int(it.get("minutes") or 30)}"> mnt</span></label>
<button class="btn sm">Simpan</button></form></div>
<div class="acts">{del_form("/pasang/delete", csrf, it["name"] + " dihapus dari server panel. Aplikasi yang sudah terpasang di komputer tidak berubah.", "Hapus installer?", id=it["id"])}</div></div>""")
    free = shutil.disk_usage(BASE).free
    upload = f"""<div class="instup" id="instup"><label class="btn" for="instfile">{icon('plus')}Unggah installer</label>
<input type="file" id="instfile" accept=".exe,.msi" hidden>
<span class="up-txt small mut">.exe / .msi, maks. {fmt_bytes(INST_MAX)} · sisa ruang server {fmt_bytes(free)}</span>
<span class="bar"><i></i></span></div>"""
    lib_html = "".join(lib) or '<p class="mut small" style="margin:6px 0 0">Belum ada installer. Unggah file .exe atau .msi.</p>'
    # komputer
    groups = {}
    for d in by_name(CFG.get("devices", [])):
        groups.setdefault(clean_group(d.get("group")), []).append(d)
    boxes, ready = [], 0
    for g, ds in keep_group_order(groups).items():
        row = []
        for d in ds:
            v = d.get("agent_version")
            if not (d.get("agent_secret") and d.get("ip")):
                why = '<span class="mut small">belum ada agen</span>'
            elif v and v < INST_MIN_AGENT:
                why = f'<a class="small" href="/settings?edit={quote(d["id"])}">agen v{v}: perbarui dulu</a>'
            else:
                why = ""
            ready += not why
            row.append(f'<label class="check wp-dev{" off" if why else ""}"><input type="checkbox" name="dev_{E(d["id"])}" value="1"'
                       f'{" disabled" if why else ""}><span>{E(d["name"])} {why}</span></label>')
        boxes.append(f'<fieldset class="wp-grp"><legend>{E(g)} <button type="button" class="lnk grpall">Centang semua</button></legend>'
                     f'<div class="wp-devs">{"".join(row)}</div></fieldset>')
    pick = "".join(f'<label class="check"><input type="radio" name="inst" value="{E(it["id"])}" data-name="{E(it["name"])}"'
                   f'{" checked" if len(items) == 1 else ""}><span>{E(it["name"])} <span class="mut small">{fmt_bytes(it["size"])}</span></span></label>'
                   for it in items)
    if not items:
        form = '<p class="mut small" style="margin:0">Unggah installer dulu di bagian atas.</p>'
    else:
        note = ("" if ready else f'<p class="small" style="color:var(--warn)">Belum ada komputer dengan agen versi {INST_MIN_AGENT}. '
                'Klik <b>Perbarui agen</b> di Pengaturan → Komputer.</p>')
        form = f"""<form method="post" action="/pasang/start" id="instform" data-confirm="" data-ok="Pasang" data-title="Pasang aplikasi?">{hidden(csrf)}
<div class="wp-step"><h3><span>1</span>Installer</h3><div class="inst-pick">{pick}</div></div>
<div class="wp-step"><h3><span>2</span>Komputer</h3>{"".join(boxes)}{note}</div>
<div class="wp-foot"><p class="small mut">Maks. {INST_PARALLEL} komputer mengunduh bersamaan. Komputer yang mati dipasang otomatis saat dihidupkan.</p>
<button class="btn primary" id="instgo" disabled data-busy="Memulai…">Pilih komputer dulu</button></div></form>"""
    live = any(not job_done(j) for j in INSTALL["jobs"])
    body = f"""<section class="card"><h2>Installer di server</h2>
<p class="mut small" style="margin:0 0 12px">Cukup diunggah sekali. Komputer mengunduhnya dari panel lewat jaringan sekolah, lalu memasangnya
tanpa jendela (senyap). Perintah senyap diisi otomatis sesuai jenis installer.</p>{upload}<div class="list">{lib_html}</div></section>
<section class="card"><h2>Pasang ke komputer</h2>{form}</section>
<section class="card"><h2>Status pemasangan</h2><div id="inststat"{' data-live="1"' if live else ''}>{pasang_status_html(csrf)}</div></section>"""
    js = PASANG_JS.replace("MAXSIZE", str(INST_MAX)).replace("DAYS", str(INST_QUEUE_DAYS))
    return shell(user, csrf, "/pasang", body, q, js)


def layar_page(user, csrf, q):
    labs = by_name([d for d in CFG.get("devices", []) if dev_kind(d) == "lab"])
    groups = {}
    for d in labs:
        groups.setdefault(clean_group(d.get("group")), []).append(d)
    secs = []
    for g in keep_group_order(groups):
        tiles = "".join(
            f'<button type="button" class="scr" data-id="{E(d["id"])}" data-name="{E(d["name"])}" data-state="checking">'
            f'<span class="scr-img"><img alt="Layar {E(d["name"])}" hidden><span class="scr-st">Memuat…</span></span>'
            f'<span class="scr-cap"><b>{E(d["name"])}</b><span class="scr-u mut small"></span></span>'
            f'<span class="scr-act mut small"></span><span class="scr-meta"><span class="scr-idle tag warn"></span>'
            f'<span class="scr-flag tag bad" hidden></span></span></button>' for d in groups[g])
        secs.append(f'<div class="sec-head"><h2>{E(g)}</h2><span class="mut small">{len(groups[g])} komputer</span></div><div class="scrgrid">{tiles}</div>')
    old = sum(1 for d in labs if d.get("agent_secret") and int(d.get("agent_version") or 0) < SCREEN_MIN_VERSION)
    note = (f'<p class="mut small">{old} komputer masih memakai agen lama — klik <b>Perbarui agen</b> di Beranda agar layarnya tampil.</p>' if old else "")
    body = f"""<div class="sec-head"><h2>Layar komputer lab</h2></div>
<p class="mut small" style="margin-top:-4px">Cuplikan layar diperbarui beberapa detik sekali, hanya selama halaman ini dibuka. Klik sebuah layar untuk memperbesar.
Komputer hanya memotret layarnya saat diminta dari halaman ini; pembukaan halaman tercatat di Aktivitas.</p>{note}
<p id="scrsum" class="scrsum" hidden></p>
{"".join(secs) or '<div class="card empty"><p class="small" style="margin:0">Belum ada komputer lab.</p></div>'}
<dialog id="scrbig" class="scrbig"><div class="scrbig-head"><h2></h2><span class="scr-u mut small"></span>
<button type="button" class="btn sm" data-close>Tutup</button></div>
<div class="scrbig-act"><span class="scr-act"></span><span class="scr-idle tag warn"></span><span class="scr-flag tag bad" hidden></span></div>
<div class="scr-img"><img alt="Layar diperbesar" hidden><span class="scr-st">Memuat…</span></div></dialog>"""
    words = ", ".join(CFG.get("screen_words", []))
    body += f"""<details class="card" style="margin-top:18px"><summary><b>Penanda layar</b></summary>
<p class="mut small">Layar diberi tanda merah bila aplikasi / judul jendela yang sedang dibuka cocok dengan <b>aturan di menu Aplikasi</b>
atau mengandung salah satu kata di bawah (huruf besar/kecil tidak dibedakan).</p>
<form method="post" action="/layar/words" class="inline">{hidden(csrf)}
<label style="flex:1 1 320px">Kata yang ditandai<input name="words" value="{E(words)}" maxlength="500" placeholder="mis. youtube, tiktok, game, netflix"></label>
<button class="btn">Simpan</button></form><p class="mut small" style="margin:6px 0 0">Pisahkan dengan koma. Kosongkan bila hanya memakai aturan aplikasi.</p></details>"""
    return shell(user, csrf, "/layar", body, q, LAYAR_JS)


def logs_page(user, csrf, q):
    vms = CFG.get("vms", [])
    vid = q.get("vm", [vms[0]["id"] if vms else ""])[0]
    vm = next((v for v in vms if v["id"] == vid), vms[0] if vms else None)
    kind = q.get("jenis", ["app"])[0]
    kind = kind if kind in dict(LOG_KINDS) else "app"
    try:
        n = max(20, min(2000, int(q.get("baris", ["200"])[0])))
    except ValueError:
        n = 200
    vm_opts = "".join(f'<option value="{E(v["id"])}"{" selected" if vm and v["id"] == vm["id"] else ""}>{E(v["name"])} ({E(v["host"])})</option>' for v in vms)
    kind_opts = "".join(f'<option value="{k}"{" selected" if k == kind else ""}>{E(lbl)}</option>' for k, lbl in LOG_KINDS)
    n_opts = "".join(f'<option{" selected" if x == n else ""}>{x}</option>' for x in (100, 200, 500, 1000, 2000))
    form = f"""<form method="get" action="/logs" class="card inline" style="gap:10px;flex-wrap:wrap;align-items:end">
<label style="flex:1 1 220px">Server<select name="vm">{vm_opts}</select></label>
<label style="flex:1 1 200px">Jenis log<select name="jenis">{kind_opts}</select></label>
<label style="flex:0 1 110px">Baris<select name="baris">{n_opts}</select></label>
<button class="btn primary">Tampilkan</button></form>"""
    body = ""
    if not vm:
        body = '<div class="card empty"><p>Belum ada server. Tambahkan di menu Server.</p></div>'
    else:
        ver = int(((VMSTATE.get(vm["id"]) or {}).get("data") or {}).get("version") or 0)
        out, err = (None, f"wol-update di {vm['name']} masih versi {ver}; baca log butuh versi {LOG_MIN_VERSION}. "
                          "Buka menu Server → Perbarui wol-update.") if ver and ver < LOG_MIN_VERSION else vm_logs(vm, kind, n)
        if err:
            body = f'<div class="flash err">{icon("alert")}<div>{E(err)}</div></div>'
        else:
            lines = out.rstrip("\n").split("\n") if out.strip() else ["(log kosong)"]
            src = lines.pop(0)[2:] if lines and lines[0].startswith("# ") else ""
            nerr = sum(1 for ln in lines if LOG_ERR.search(ln))
            rows = "".join(f'<div class="ll{" le" if LOG_ERR.search(ln) else ""}">{E(ln) or "&nbsp;"}</div>' for ln in lines)
            body = f"""<div class="card"><div class="inline" style="gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
<b>{E(vm['name'])} · {E(dict(LOG_KINDS)[kind])}</b><span class="mut small">{E(src)} · {len(lines)} baris · {nerr} baris error/peringatan · {time.strftime('%H:%M:%S')}</span></div>
<div class="inline" style="gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
<input id="lf" type="search" placeholder="Saring teks…" style="flex:1 1 200px">
<label class="check" style="margin:0"><input type="checkbox" id="le"><span>Hanya error</span></label>
<label class="check" style="margin:0"><input type="checkbox" id="lr"><span>Muat ulang tiap 15 detik</span></label></div>
<div class="logview" id="lv">{rows}</div></div>"""
    note = ('<p class="mut small">Hanya-baca. Log yang bisa dibuka ditentukan wol-update di tiap VM (tidak bisa membuka berkas lain). '
            'Jenis yang tidak ada di VM itu tampil "belum ada berkas log".</p>')
    return shell(user, csrf, "/logs", f'<div class="sec-head"><h2>Log server</h2></div>{form}{body}{note}', q, LOGS_JS)


LOGS_JS = """
(function(){var lv=document.getElementById('lv');if(!lv)return;var f=document.getElementById('lf'),e=document.getElementById('le'),r=document.getElementById('lr');
var k='wol-log-auto';try{r.checked=localStorage.getItem(k)==='1'}catch(x){}
function apply(){var t=f.value.toLowerCase();lv.querySelectorAll('.ll').forEach(function(d){var ok=(!e.checked||d.classList.contains('le'))&&(!t||d.textContent.toLowerCase().indexOf(t)>=0);d.style.display=ok?'':'none'})}
f.oninput=apply;e.onchange=apply;lv.scrollTop=lv.scrollHeight;
r.onchange=function(){try{localStorage.setItem(k,r.checked?'1':'0')}catch(x){}};
setInterval(function(){if(r.checked&&!f.value&&document.visibilityState==='visible')location.reload()},15000);})();
"""


TERM_JS = """
(function(){
var el=document.getElementById('term');if(!el)return;
var csrf=el.dataset.csrf,sid=null,since=0,alive=false,q=[],sending=false;
var stat=document.getElementById('tstat'),sel=document.getElementById('tvm'),openBtn=document.getElementById('topen'),closeBtn=document.getElementById('tclose');
var term=new Terminal({cursorBlink:true,fontSize:14,scrollback:5000,fontFamily:'ui-monospace,"Cascadia Mono",Consolas,monospace',
  theme:{background:'#0d1117',foreground:'#d1d9e0',cursor:'#d1d9e0',selectionBackground:'#264f78'}});
var fit=new FitAddon.FitAddon();term.loadAddon(fit);term.open(el);fit.fit();
var who=el.dataset.who,mode=null,buf='',uname='';
function setStat(t,cls){stat.textContent=t;stat.className='pill '+(cls||'')}
function controls(on){sel.disabled=!on;openBtn.disabled=!on}
function ready(){term.writeln('Pilih VM lalu klik Buka. Sesi direkam dan ditutup otomatis setelah 30 menit tanpa aktivitas.')}
function prompt(){mode='login';buf='';term.write('\\r\\nwol-panel login: ')}
function relogin(msg){who='';sid=null;alive=false;controls(false);closeBtn.disabled=true;setStat('Belum login','');if(msg)term.writeln('\\r\\n'+msg);prompt();term.focus()}
function unlock(u,p){mode='wait';
 fetch('/terminal/unlock',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
  body:'csrf='+encodeURIComponent(csrf)+'&u='+encodeURIComponent(u)+'&p='+encodeURIComponent(p)}).then(function(r){return r.json()}).then(function(j){
  if(j.ok){who=j.who;mode=null;term.writeln('Login berhasil. Selamat datang, '+who+'.');ready();controls(true);setStat('Masuk sebagai '+who,'on');sel.focus()}
  else{term.writeln(j.error||'Login incorrect');prompt()}
 }).catch(function(){term.writeln('Gagal menghubungi panel.');prompt()})}
if(who){ready();controls(true)}else{controls(false);term.writeln('WOL Panel — terminal VM');term.writeln('Masuk dengan akun admin WOL Panel.');prompt();term.focus()}
function post(url,body,type){return fetch(url,{method:'POST',headers:{'X-CSRF':csrf,'Content-Type':type||'application/x-www-form-urlencoded'},body:body})}
function b64(s){var bin=atob(s),u=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u}
function poll(){if(!sid)return;var my=sid;
 fetch('/terminal/out?sid='+encodeURIComponent(my)+'&since='+since,{cache:'no-store'}).then(function(r){
  if(r.status===401||r.status===403){throw new Error('auth')}return r.json()}).then(function(j){
  if(my!==sid)return;if(j.d)term.write(b64(j.d));since=j.n;
  if(j.alive){poll()}else{relogin('Logout. Login lagi untuk membuka terminal.')}
 }).catch(function(e){if(e.message==='auth'){relogin('Sesi login terminal habis. Silakan login lagi.');return}setTimeout(poll,2000)})}
function flush(){if(sending||!q.length||!sid)return;sending=true;var data=q.join('');q=[];
 post('/terminal/in?sid='+encodeURIComponent(sid),data,'text/plain;charset=utf-8').finally(function(){sending=false;flush()})}
term.onData(function(d){
 if(alive){q.push(d);flush();return}
 if(mode!=='login'&&mode!=='pass')return;
 for(var i=0;i<d.length;i++){var c=d[i];
  if(c==='\\r'){if(mode==='login'){if(!buf)return prompt();uname=buf;buf='';mode='pass';term.write('\\r\\nPassword: ')}
   else{var p=buf;buf='';term.write('\\r\\n');return unlock(uname,p)}}
  else if(c==='\\x7f'||c==='\\b'){if(buf.length){buf=buf.slice(0,-1);if(mode==='login')term.write('\\b \\b')}}
  else if(c==='\\x03'){term.write('^C');return prompt()}
  else if(c>=' '){buf+=c;if(mode==='login')term.write(c)}}
});
var rt;function resize(){fit.fit();if(!sid)return;clearTimeout(rt);rt=setTimeout(function(){
 post('/terminal/resize','sid='+encodeURIComponent(sid)+'&rows='+term.rows+'&cols='+term.cols)},150)}
window.addEventListener('resize',resize);
openBtn.onclick=function(){openBtn.disabled=true;sel.disabled=true;setStat('Menyambungkan…','wait');term.reset();
 post('/terminal/open','vm='+encodeURIComponent(sel.value)+'&rows='+term.rows+'&cols='+term.cols).then(function(r){return r.json()}).then(function(j){
  if(j.relogin){return relogin('Sesi login terminal habis. Silakan login lagi.')}
  if(!j.sid){term.writeln('\\r\\n'+(j.error||'Gagal membuka terminal.'));setStat('Gagal','bad');openBtn.disabled=false;sel.disabled=false;return}
  sid=j.sid;since=0;alive=true;closeBtn.disabled=false;setStat('Tersambung ke '+sel.options[sel.selectedIndex].text,'on');term.focus();poll();
 })};
closeBtn.onclick=function(){if(sid)post('/terminal/close','sid='+encodeURIComponent(sid));closeBtn.disabled=true;setStat('Memutuskan…','wait')};
window.addEventListener('beforeunload',function(){if(sid&&alive)navigator.sendBeacon&&fetch('/terminal/close',{method:'POST',keepalive:true,
 headers:{'X-CSRF':csrf,'Content-Type':'application/x-www-form-urlencoded'},body:'sid='+encodeURIComponent(sid)})});
})();
"""


def terminal_page(user, csrf, q, lan_ok, unlocked, panel_url=""):
    vms = [v for v in CFG.get("vms", []) if v.get("terminal")]
    head = '<div class="sec-head"><h2>Terminal</h2></div>'
    if not lan_ok:
        body = (head + f'<div class="card">{icon("alert")} <b>Terminal hanya bisa dibuka dari jaringan sekolah.</b>'
                '<p class="mut small" style="margin:8px 0 0">Untuk keamanan, terminal ditolak bila panel dibuka lewat internet / NPMplus. '
                f'Buka panel langsung dari komputer di jaringan sekolah{": " + E(panel_url) if panel_url else ""}.</p></div>')
        return shell(user, csrf, "/terminal", body, q)
    if not vms:
        body = (head + f'<div class="card empty">{icon("monitor")}<h3 style="margin:8px 0 4px">Belum ada VM yang diizinkan terminal</h3>'
                '<p class="small" style="margin:0 0 14px">Di menu Server, klik <b>Izinkan terminal</b> pada VM, lalu jalankan perintah pasangnya di VM itu.</p>'
                '<a class="btn primary" href="/servers">Buka Server</a></div>')
        return shell(user, csrf, "/terminal", body, q)
    pre = q.get("vm", [""])[0]
    tuser = lambda v: ((VMSTATE.get(v["id"]) or {}).get("data") or {}).get("term_user") or "?"
    opts = "".join(f'<option value="{E(v["id"])}"{" selected" if v["id"] == pre else ""}>{E(v["name"])} ({E(tuser(v))}@{E(v["host"])})</option>' for v in vms)
    body = f"""<link rel="stylesheet" href="/static/xterm.css">
<div class="sec-head"><h2>Terminal</h2><span id="tstat" class="pill">{'Masuk sebagai ' + E(unlocked) if unlocked else 'Belum login'}</span></div>
<div class="card" style="padding:12px">
<div class="inline" style="margin-bottom:10px"><label style="flex:1 1 220px;margin:0">VM<select id="tvm" style="margin-top:4px">{opts}</select></label>
<button class="btn primary" id="topen" type="button">Buka</button><button class="btn" id="tclose" type="button" disabled>Putuskan</button></div>
<div id="term" data-csrf="{csrf}" data-who="{E(unlocked or '')}" style="height:min(70vh,560px);background:#0d1117;border-radius:9px;padding:6px;overflow:hidden"></div>
<p class="mut small" style="margin:10px 0 0">Login dengan akun admin WOL Panel, lalu pilih VM. Di VM Anda masuk sebagai user biasa (tertera di pilihan VM); untuk root ketik <span class="mono">sudo -i</span>. Semua tampilan sesi direkam di panel (<span class="mono">vmlogs/terminal/</span>).
Salin: pilih teks · Tempel: Ctrl+Shift+V / klik kanan.</p></div>
<script src="/static/xterm.js"></script><script src="/static/xterm-addon-fit.js"></script>"""
    return shell(user, csrf, "/terminal", body.replace('"wrap"', '"wrap"'), q, TERM_JS)


def account_page(user, csrf, q):
    body = f"""<div class="sec-head"><h2>Akun</h2></div><section class="card"><h2>Ganti password</h2>
<form method="post" action="/account">{hidden(csrf)}
<input type="text" name="username" value="{E(user)}" autocomplete="username" hidden>
<label>Password lama<input name="old" type="password" required autocomplete="current-password"></label>
<div class="grid"><label>Password baru<input name="p1" type="password" minlength="8" required autocomplete="new-password">
<span class="hint">Minimal 8 karakter.</span></label>
<label>Ulangi password baru<input name="p2" type="password" minlength="8" required autocomplete="new-password"></label></div>
<button class="btn primary" data-busy="Menyimpan…">Ganti password</button></form>
<p class="mut small" style="margin:12px 0 0">Setelah password diganti, sesi di perangkat lain otomatis keluar.</p></section>"""
    return shell(user, csrf, "/account", body, q)


# --------------------------------------------------------------- handler
class Handler(BaseHTTPRequestHandler):
    server_version = "WOLPanel"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def client_ip(self):
        if CFG.get("trust_proxy"):
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0]

    def session(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE in c:
            tok = c[COOKIE].value
            u = verify_session(tok)
            if u and is_admin(u) and not self.lan_direct():
                return None, None  # akun admin hanya dari jaringan sekolah / VPN
            if u:
                return u, tok
        return None, None

    def _send(self, status, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, loc, extra=None):
        self.send_response(303)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()

    form_kind = "desktop"

    def back(self, path, msg, err=False, **extra):
        if path == "/settings" and "tab" not in extra and self.form_kind == "lab":
            extra["tab"] = "lab"  # kembali ke tab Komputer lab bila aksinya dari sana
        params = {"msg": msg, **extra}
        if err:
            params["err"] = "1"
        self.redirect(f"{path}?{urlencode(params)}")

    def cookie_header(self, value, max_age):
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
        return ("Set-Cookie", f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")

    # ---------------- GET
    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/login":
            return self._send(200, login_page(external=not self.lan_direct()))
        if url.path in ("/static/xterm.js", "/static/xterm-addon-fit.js", "/static/xterm.css"):
            try:
                with open(os.path.join(BASE, url.path.lstrip("/")), "rb") as f:
                    data = f.read()
            except OSError:
                return self._send(404, "Tidak ditemukan")
            ctype = "text/css; charset=utf-8" if url.path.endswith(".css") else "application/javascript; charset=utf-8"
            return self._send(200, data, ctype, [("Cache-Control", "public, max-age=86400")])
        m = re.fullmatch(r"/vm/([A-Za-z0-9_-]{20,64})\.sh", url.path)
        if m:  # skrip pasang akses update untuk VM (token sementara)
            ent = VM_TOKENS.get(m.group(1)) if self.lan_direct() else None
            vm = ent and ent[1] > time.time() and next((v for v in CFG["vms"] if v["id"] == ent[0]), None)
            if not vm:
                return self._send(200, "echo 'Perintah sudah kedaluwarsa. Buat ulang dari WOL Panel: Server -> Pasang ulang.'; exit 1\n",
                                  "text/plain; charset=utf-8")
            write_log("-", "unduh-vm", vm["id"], self.client_ip())
            return self._send(200, vm_install_script(vm), "text/plain; charset=utf-8")
        m = re.fullmatch(r"/join/([A-Za-z0-9_-]{20,64})\.ps1", url.path)
        if m:  # skrip daftar komputer (tanpa login, memakai token Tambah lewat skrip)
            _, j = join_by_token(m.group(1))
            if not j or not self.lan_direct():
                return self._send(200, "Write-Host 'Perintah sudah kedaluwarsa atau dicabut. Buat ulang di panel: Pengaturan -> Komputer -> Tambah lewat skrip.' -ForegroundColor Red\n",
                                  "text/plain; charset=utf-8")
            write_log("-", "unduh-skrip-daftar", "-", self.client_ip())
            return self._send(200, join_script(self.request.getsockname()[0], j["tok"]), "text/plain; charset=utf-8")
        m = re.fullmatch(r"/wp/([0-9a-f]{64})\.(jpg|png)", url.path)
        if m:  # gambar wallpaper: diunduh agen dari jaringan sekolah, atau dilihat admin
            wu, _ = self.session()
            if not (self.lan_direct() or (wu and is_admin(wu))):
                return self._send(403, "Ditolak")
            w = next((x for x in CFG.get("wallpapers", []) if x["id"] == m.group(1) and x["ext"] == m.group(2)), None)
            try:
                with open(wp_path(w), "rb") as f:
                    data = f.read()
            except (OSError, TypeError):
                return self._send(404, "Tidak ditemukan")
            return self._send(200, data, "image/png" if w["ext"] == "png" else "image/jpeg", [("Cache-Control", "private, max-age=86400")])
        m = re.fullmatch(r"/inst/([0-9a-f]{64})\.(exe|msi)", url.path)
        if m:  # installer: diunduh agen komputer terdaftar di jaringan sekolah, atau admin
            wu, _ = self.session()
            dev_ips = {d.get("ip") for d in CFG.get("devices", []) if d.get("agent_secret")}
            if not ((self.lan_direct() and self.client_address[0] in dev_ips) or (wu and is_admin(wu))):
                return self._send(403, "Ditolak")
            it = next((x for x in CFG.get("installers", []) if x["id"] == m.group(1) and x["ext"] == m.group(2)), None)
            return self.send_installer(it)
        m = re.fullmatch(r"/agent/([A-Za-z0-9_-]{20,64})\.ps1", url.path)
        if m:  # unduh pemasang agen memakai token sementara (tanpa login, diambil dari komputer tujuan)
            ent = AGENT_TOKENS.get(m.group(1)) if self.lan_direct() else None
            dev = ent and ent[1] > time.time() and next((d for d in CFG["devices"] if d["id"] == ent[0]), None)
            if not dev or not dev.get("agent_secret"):
                return self._send(200, "Write-Host 'Perintah sudah kedaluwarsa. Buat ulang dari WOL Panel: Pengaturan -> Agen.' -ForegroundColor Red\n",
                                  "text/plain; charset=utf-8")
            write_log("-", "unduh-agen", dev["id"], self.client_ip())
            return self._send(200, agent_script(dev), "text/plain; charset=utf-8")
        user, tok = self.session()
        if not user:
            if url.path.startswith("/api/"):
                return self._send(401, '{"error":"login"}', "application/json")
            return self.redirect("/login")
        q = parse_qs(url.query)
        csrf = csrf_for(tok)
        if url.path == "/":
            return self._send(200, home_page(user, csrf, q))
        if url.path == "/api/status":
            st = all_status(user_devices(user))
            return self._send(200, json.dumps(st), "application/json")
        if url.path == "/api/vmmetrics":  # isi blok kinerja server, diperbarui halaman Server tiap 30 detik
            if not is_admin(user):
                return self._send(403, "{}", "application/json")
            return self._send(200, json.dumps({v["id"]: metrics_html(v) for v in CFG.get("vms", [])}), "application/json")
        if url.path == "/api/vmstatus":  # dicek terpisah agar status server tidak menunggu cek komputer
            return self._send(200, json.dumps(vm_online_all() if is_admin(user) else {}), "application/json")
        if url.path == "/account":
            return self._send(200, account_page(user, csrf, q))
        if url.path == "/settings":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, settings_page(user, csrf, q))
        if url.path == "/wallpaper":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, wallpaper_page(user, csrf, q))
        if url.path == "/apps":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, apps_page(user, csrf, q))
        if url.path == "/servers":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, servers_page(user, csrf, q))
        if url.path == "/pasang":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, pasang_page(user, csrf, q))
        if url.path == "/api/pasang":
            if not is_admin(user):
                return self._send(403, "", "text/plain")
            return self._send(200, pasang_status_html(csrf))
        if url.path == "/layar":
            if not is_admin(user):
                return self.redirect("/")
            if time.time() - LAYAR_LOGGED.get(user, 0) > 1800:  # cukup sekali per 30 menit, agar Aktivitas tidak penuh
                LAYAR_LOGGED[user] = time.time()
                write_log(user, "lihat-layar", "komputer lab", self.client_ip())
            return self._send(200, layar_page(user, csrf, q))
        if url.path == "/api/screen":
            dev = next((d for d in CFG.get("devices", []) if d["id"] == (q.get("id") or [""])[0] and dev_kind(d) == "lab"), None)
            if not is_admin(user) or not dev:
                return self._send(403, "{}", "application/json")
            big = (q.get("big") or [""])[0] == "1"
            return self._send(200, json.dumps(screen_of(dev, user, 1280 if big else 480, fast=big)), "application/json")
        if url.path == "/logs":
            if not is_admin(user):
                return self.redirect("/")
            return self._send(200, logs_page(user, csrf, q))
        if url.path == "/terminal":
            if not is_admin(user):
                return self.redirect("/")
            owner = tok_hash(tok)
            TERM_UNLOCK.pop(owner, None)  # seperti konsol: tiap kali dibuka harus login
            with TERMS_LOCK:
                mine = [t for t in TERMS.values() if t.owner == owner and t.alive]
            for t in mine:
                t.close()
            return self._send(200, terminal_page(user, csrf, q, self.lan_direct(), None,
                                                 "" if self.lan_direct() else "http://<IP container panel>:" + str(int(CFG.get('port', 8080)))))
        if url.path == "/terminal/out":
            t = self.term_session(user, tok, q.get("sid", [""])[0], ended_ok=True)
            if not t:
                return self._send(403, '{"error":"sesi"}', "application/json")
            try:
                since = int(q.get("since", ["0"])[0])
            except ValueError:
                since = 0
            data, nxt, alive = t.read(since)
            return self._send(200, json.dumps({"d": base64.b64encode(data).decode(), "n": nxt, "alive": alive}), "application/json")
        if url.path == "/api/vmjob":
            if not is_admin(user):
                return self._send(403, "{}", "application/json")
            vid = q.get("id", [""])[0]
            job = VM_JOBS.get(vid) or (VMSTATE.get(vid) or {}).get("last_job") or {}
            try:
                with open(vm_log_path(vid), encoding="utf-8", errors="replace") as f:
                    log = f.read()[-60000:]
            except (OSError, ValueError):
                log = ""
            return self._send(200, json.dumps({"running": vm_job_running(vid), "rc": job.get("rc"),
                                               "title": VM_ACTIONS.get(job.get("action"), ""), "log": log}), "application/json")
        self._send(404, page("Tidak ditemukan", '<p>Halaman tidak ditemukan. <a href="/">Kembali</a></p>'))

    # ---------------- POST
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if urlparse(self.path).path == "/wallpaper/upload":
            return self.do_wallpaper_upload(n)
        if urlparse(self.path).path == "/pasang/upload":
            return self.do_inst_upload(n)
        if n > 20_000:
            return self._send(413, "Terlalu besar")
        raw = self.rfile.read(n)
        path = urlparse(self.path).path
        form = {} if path == "/terminal/in" else \
            {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        ip = self.client_ip()
        self.form_kind = form.get("kind") if form.get("kind") in KINDS else "desktop"

        if path == "/login":
            return self.do_login(form, ip)
        m = re.fullmatch(r"/join/([A-Za-z0-9_-]{20,64})", path)
        if m:
            return self.do_join(m.group(1), raw, ip)
        if path == "/agent/beat":  # laporan IP dari agen (tanpa login, ditandatangani kunci agen)
            if not self.lan_direct():
                return self._send(403, "Ditolak")
            try:
                data = json.loads(raw.decode("utf-8-sig"))
                assert isinstance(data, dict)
            except Exception:
                return self._send(400, "data tidak valid")
            res = agent_beat(data, self.client_address[0])
            return self._send(200 if res == "ok" else 400, res, "text/plain; charset=utf-8")

        user, tok = self.session()
        if path.startswith("/terminal/") and path != "/terminal/unlock":
            return self.do_terminal_api(path, raw, form, user, tok)
        if not user:
            return self.redirect("/login")
        if not hmac.compare_digest(form.get("csrf", ""), csrf_for(tok)):
            return self._send(403, page("Ditolak", '<p>Sesi kedaluwarsa, silakan <a href="/">muat ulang halaman</a>.</p>'))

        if path == "/logout":
            return self.redirect("/login", [self.cookie_header("", 0)])
        if path == "/wake-group":
            return self.do_wake_group(form, user, ip)
        if path.startswith("/pasang/"):
            if not is_admin(user):
                return self.back("/", "Khusus admin.", True)
            return self.do_pasang(path, form, user, ip)
        if path == "/layar/words":
            if not is_admin(user):
                return self.back("/", "Khusus admin.", True)
            words = [w.strip()[:40] for w in form.get("words", "").split(",") if w.strip()][:30]
            with CFG_LOCK:
                CFG["screen_words"] = words
                save_config(CFG)
            SCREEN_CACHE.clear()
            return self.back("/layar", "Kata penanda disimpan." if words else "Kata penanda dikosongkan.")
        if path == "/shutdown-group":
            return self.do_shutdown_group(form, user, ip)
        if path == "/wake-group/stop":
            if WAKE_JOB.get("running") and (is_admin(user) or WAKE_JOB.get("by") == user):
                WAKE_JOB["stop"] = True
                return self.back("/", "Dihentikan. Komputer yang sudah dikirimi perintah tetap menyala.")
            return self.back("/", "Tidak ada yang sedang berjalan.")
        if path == "/wake":
            return self.do_wake(form, user, ip)
        if path == "/shutdown":
            return self.do_shutdown(form, user, ip)
        if path == "/account":
            return self.do_account(form, user, ip)

        if not is_admin(user):
            return self._send(403, page("Ditolak", "<p>Hanya admin yang boleh mengubah pengaturan.</p>"))
        if path == "/devices/test":
            dev = next((d for d in CFG["devices"] if d["id"] == form.get("id")), None)
            dest = "/" if form.get("back") == "home" else "/settings"
            if not dev:
                return self.back(dest, "Komputer tidak ditemukan.", True)
            return self.back(dest, diagnose(dev))
        if path == "/apps/scan":
            return self.do_apps_scan(form, user, ip)
        if path == "/servers/agent-check":
            ids = [v for v in CFG["vms"] if form.get("id") in ("semua", v["id"])]
            if not ids:
                return self.back("/servers", "VM tidak ditemukan.", True)
            todo = [v for v in ids if v["id"] not in AGENT_RUNNING]
            for v in todo:
                AGENT_RUNNING.add(v["id"])  # langsung tampil "Mengecek agen…" saat halaman dimuat ulang

            def jalan(vs=todo):
                for v in vs:
                    run_agent_check(v)
            threading.Thread(target=jalan, daemon=True).start()
            write_log(user, "cek-agen", form.get("id") or "", ip)
            return self.back("/servers", f"Cek agen dimulai untuk {len(todo)} server — hasilnya muncul di tiap kartu.")
        if path == "/servers/check":
            return self.do_vm_check(form, user, ip)
        if path == "/servers/run":
            return self.do_vm_run(form, user, ip)
        if path == "/servers/install-app":
            return self.do_vm_install_app(form, user, ip)
        if path == "/servers/update-all":
            n = sum(1 for vm in CFG.get("vms", []) if not vm_job_running(vm["id"]) and vm_update_plan(vm))
            dest = "/" if form.get("back") == "home" else "/servers"
            if not n:
                return self.back(dest, "Tidak ada pembaruan. Klik Cek semua dulu untuk memastikan.")
            write_log(user, "vm-update-semua", f"{n} VM", ip)
            threading.Thread(target=update_all_vms, args=(user,), daemon=True).start()
            return self.back(dest, f"Update {n} VM dimulai. Proses tiap VM tampil di kartunya masing-masing (menu Server).")
        if path == "/terminal/unlock":  # dipanggil dari layar login di dalam terminal
            reply = lambda d: self._send(200, json.dumps(d), "application/json")
            if not self.lan_direct():
                return reply({"ok": False, "error": "Terminal hanya bisa dibuka dari jaringan sekolah."})
            now = time.time()
            recent = [t for t in FAILS.get(ip, []) if now - t < FAIL_WINDOW]
            FAILS[ip] = recent
            if len(recent) >= FAIL_LIMIT:
                return reply({"ok": False, "error": "Terlalu banyak percobaan gagal. Coba lagi 10 menit lagi."})
            # admin mana pun boleh membuka terminal dengan akunnya sendiri
            who = form.get("u", "").strip()
            rec = CFG["users"].get(who)
            if not (rec and rec.get("role") == "admin" and check_password(form.get("p", ""), rec["hash"])):
                FAILS[ip].append(now)
                write_log(user, "terminal-gagal", "-", ip)
                time.sleep(1)
                return reply({"ok": False, "error": "Login incorrect"})
            TERM_UNLOCK[tok_hash(tok)] = (now + TERM_UNLOCK_TTL, who)
            write_log(who, "terminal-buka-kunci", "-" if who == user else f"login panel {user}", ip)
            return reply({"ok": True, "who": who})
        if path == "/devices/agent-update":
            dev = next((d for d in CFG["devices"] if d["id"] == form.get("id")), None)
            if not dev or not dev.get("agent_secret"):
                return self.back("/settings", "Komputer ini belum dipasangi agen.", True)
            if dev["id"] in SCAN_BUSY:
                return self.back("/settings", "Komputer ini sedang diproses, coba sebentar lagi.", True)
            SCAN_BUSY.add(dev["id"])
            try:
                ok, msg = agent_update(dev, user)
            finally:
                SCAN_BUSY.discard(dev["id"])
            return self.back("/" if form.get("back") == "home" else "/settings", msg, not ok)
        if path == "/agent-update-group":
            group = form.get("group", "")
            old = [d for d in CFG["devices"] if clean_group(d.get("group")) == group and agent_outdated(d)]
            if not old:
                return self.back("/", "Semua agen di kategori ini sudah versi terbaru.")
            if AGENT_JOB.get("running"):
                return self.back("/", f"Masih memperbarui agen {AGENT_JOB['group']}, tunggu sebentar.", True)
            AGENT_JOB.update(running=True, group=group, n=len(old), start=time.time())
            threading.Thread(target=agent_update_group, args=(old, user, ip), daemon=True).start()
            return self.back("/", f"Memperbarui agen di {len(old)} komputer {group}. Butuh sekitar 1 menit; "
                                  "hasilnya tampil di Aktivitas dan label versi tiap komputer.")
        if path == "/apps/uninstall":
            return self.do_apps_uninstall(form, user, ip)
        if path == "/apps/dismiss":
            return self.do_apps_dismiss(form, user, ip)
        if path == "/wallpaper/check":
            wp_check_all(force=True)
            n = sum(1 for d in CFG["devices"] if wp_flagged(d))
            return self.back("/wallpaper", f"Selesai dicek: {n} komputer wallpapernya diganti." if n else "Selesai dicek: semua sesuai.", bool(n))
        if path == "/wallpaper/auto":
            with CFG_LOCK:
                CFG["wp_auto_restore"] = form.get("on") == "1"
                save_config(CFG)
            write_log(user, "wallpaper-otomatis", "aktif" if CFG["wp_auto_restore"] else "mati", ip)
            return self.back("/wallpaper", "Kembalikan otomatis " + ("aktif: wallpaper yang diganti dipasang ulang setiap kali dicek."
                                                                     if CFG["wp_auto_restore"] else "dimatikan."))
        if path == "/wallpaper/accept":
            d = next((x for x in CFG["devices"] if x["id"] == form.get("id")), None)
            if not d or not d.get("wp_check"):
                return self.back("/wallpaper", "Komputer tidak ditemukan.", True)
            with CFG_LOCK:
                d["wp_accept"] = d["wp_check"].get("sig")
                save_config(CFG)
            write_log(user, "wallpaper-setujui", d["id"], ip)
            return self.back("/wallpaper", f"Wallpaper di {d['name']} disetujui.")
        if path == "/wallpaper/restore":
            targets = [x for x in CFG["devices"] if wp_flagged(x)] if form.get("id") == "semua" else \
                      [x for x in CFG["devices"] if x["id"] == form.get("id") and x.get("wallpaper")]
            if not targets:
                return self.back("/wallpaper", "Tidak ada yang perlu dikembalikan.", True)
            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(lambda x: wp_send(x, x["wallpaper"]["src"], x["wallpaper"]["style"], x["wallpaper"]["lock"], user), targets))
            okn = sum(1 for r in results if r["ok"])
            for x, r in zip(targets, results):
                write_log(user, "wallpaper-dikembalikan" if r["ok"] else "wallpaper-gagal-dikembalikan", f"{x['id']}: {r['msg']}", ip)
            fail = [f"{x['name']}: {r['msg']}" for x, r in zip(targets, results) if not r["ok"]]
            return self.back("/wallpaper", f"Dikembalikan di {okn} dari {len(targets)} komputer." + (" Gagal — " + "; ".join(fail) if fail else ""), bool(fail))
        with CFG_LOCK:
            if path == "/servers/add":
                return self.do_vm_add(form, user, ip)
            if path == "/servers/delete":
                return self.do_vm_delete(form, user, ip)
            if path == "/servers/install":
                return self.do_vm_install(form, user, ip)
            if path == "/servers/new-host":
                vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
                if not vm:
                    return self.back("/servers", "VM tidak ditemukan.", True)
                forget_hostkey(vm)
                with VM_LOCK:
                    VMSTATE[vm["id"]] = {}  # data VM lama tidak berlaku
                    save_vmstate()
                write_log(user, "vm-kunci-host-baru", vm["id"], ip)
                return self.do_vm_install(form, user, ip)
            if path == "/servers/interval":
                return self.do_vm_interval(form, user, ip)
            if path == "/servers/terminal":
                return self.do_vm_terminal_toggle(form, user, ip)
            if path == "/apps/rules/add":
                return self.do_rule_add(form, user, ip)
            if path == "/apps/rules/toggle":
                return self.do_rule_toggle(form, user, ip)
            if path == "/apps/rules/delete":
                return self.do_rule_delete(form, user, ip)
            if path == "/apps/interval":
                return self.do_scan_interval(form, user, ip)
            if path == "/devices/save":
                return self.do_device_save(form, user, ip)
            if path == "/devices/delete":
                return self.do_device_delete(form, user, ip)
            if path == "/devices/agent":
                return self.do_agent(form, user, ip)
            if path == "/devices/agent-remove":
                return self.do_agent_remove(form, user, ip)
            if path == "/devices/join-new":
                kind = self.form_kind
                CFG.setdefault("joins", {})[kind] = {"tok": secrets.token_urlsafe(24), "exp": int(time.time()) + JOIN_TTL, "by": user,
                                                     "group": clean_group(form.get("group") or KIND_GROUP[kind])}
                save_config(CFG)
                write_log(user, "buat-perintah-daftar", KINDS[kind], ip)
                return self.redirect(f"/settings?tab={KIND_TAB[kind]}#join")
            if path == "/devices/join-revoke":
                CFG.setdefault("joins", {}).pop(self.form_kind, None)
                save_config(CFG)
                write_log(user, "cabut-perintah-daftar", "-", ip)
                return self.back("/settings", "Perintah daftar dicabut. Komputer yang sudah mendaftar tetap ada di daftar tunggu.")
            if path == "/devices/pending-add":
                return self.do_pending_add(form, user, ip)
            if path == "/wallpaper/apply":
                if WP_JOB.get("running"):
                    return self.back("/wallpaper", "Penerapan sebelumnya masih berjalan.", True)
                src = form.get("src", "default")
                if src != "default" and not any(w["id"] == src for w in CFG.get("wallpapers", [])):
                    return self.back("/wallpaper", "Gambar tidak ditemukan.", True)
                style = form.get("style") if form.get("style") in dict(WP_STYLES) else "fill"
                devs = [d for d in CFG["devices"] if form.get("dev_" + d["id"]) == "1" and d.get("agent_secret")]
                if not devs:
                    return self.back("/wallpaper", "Centang minimal satu komputer yang sudah beragen.", True)
                threading.Thread(target=apply_wallpaper, args=(devs, src, style, form.get("lock") == "1", user), daemon=True).start()
                return self.redirect("/wallpaper#wpres")  # hasil di bawah formulir
            if path == "/wallpaper/delete":
                w = next((x for x in CFG.get("wallpapers", []) if x["id"] == form.get("id")), None)
                if not w:
                    return self.back("/wallpaper", "Gambar tidak ditemukan.", True)
                CFG["wallpapers"] = [x for x in CFG["wallpapers"] if x is not w]
                save_config(CFG)
                try:
                    os.remove(wp_path(w))
                except OSError:
                    pass
                write_log(user, "wallpaper-hapus", w["name"], ip)
                return self.back("/wallpaper", f"{w['name']} dihapus.")
            if path == "/devices/discover":
                if DISCOVERY.get("running"):
                    return self.back("/settings", "Pencarian sedang berjalan.", True)
                try:
                    nets = parse_scan_nets(form.get("nets", ""))
                except ValueError as e:
                    return self.back("/settings", f"Subnet tidak valid: {e}.", True)
                DISCOVERY["kind"] = self.form_kind
                DISCOVERY["group"] = clean_group(form.get("group") or KIND_GROUP[self.form_kind])
                threading.Thread(target=run_discovery, args=(nets, user), daemon=True).start()
                return self.redirect(f"/settings?tab={KIND_TAB[self.form_kind]}#discover")
            if path == "/devices/discover-add":
                return self.do_discover_add(form, user, ip)
            if path == "/devices/pending-ignore":
                CFG["pending"] = [p for p in CFG["pending"] if p["mac"] != form.get("mac")]
                save_config(CFG)
                return self.back("/settings", "Dihapus dari daftar tunggu. Agen di komputer itu tidak dipakai panel.")
            if path == "/users/save":
                return self.do_user_save(form, user, ip)
            if path == "/users/delete":
                return self.do_user_delete(form, user, ip)
            if path == "/settings/general":
                return self.do_general(form, user, ip)
            if path == "/settings/bm":
                return self.do_bm(form, user, ip)
            if path == "/settings/bm-test":
                return self.do_bm_test(user, ip)
        self._send(404, "Tidak ditemukan")

    def do_login(self, form, ip):
        now = time.time()
        recent = [t for t in FAILS.get(ip, []) if now - t < FAIL_WINDOW]
        FAILS[ip] = recent
        if len(recent) >= FAIL_LIMIT:
            return self._send(429, login_page("Terlalu banyak percobaan gagal. Coba lagi 10 menit lagi.", not self.lan_direct()))
        u, p = form.get("u", ""), form.get("p", "")
        rec = CFG["users"].get(u)
        ok = rec and check_password(p, rec["hash"])
        if ok and rec.get("role") == "admin" and not self.lan_direct():
            write_log(u, "login-admin-luar-ditolak", "-", ip)
            ok = False  # admin dari luar ditolak dengan pesan yang sama (tidak membocorkan password benar)
        if ok:
            FAILS.pop(ip, None)
            write_log(u, "login", "-", ip)
            return self.redirect("/", [self.cookie_header(make_session(u), int(CFG.get("session_hours", 12)) * 3600)])
        FAILS[ip].append(now)
        time.sleep(1)
        return self._send(401, login_page("Nama pengguna atau password salah.", not self.lan_direct()))

    def do_wake(self, form, user, ip):
        dev = next((d for d in CFG.get("devices", []) if d["id"] == form.get("id")), None)
        if not dev or not can_access(user, dev):
            return self.back("/", "Komputer tidak dikenal.", True)
        if time.time() - WAKE_COOLDOWN.get(dev["id"], 0) < 10:
            return self.back("/", "Perintah baru saja dikirim, tunggu sebentar.", waking=dev["id"])
        try:
            res = send_wol(dev)
        except Exception as e:
            return self.back("/", f"Gagal mengirim: {e}", True)
        WAKE_COOLDOWN[dev["id"]] = time.time()
        via = f" (juga lewat agen {', '.join(res['relays'][:3])})" if res["relays"] else ""
        write_log(user, "nyalakan", dev["id"] + via, ip)
        return self.back("/", f"Perintah menyalakan dikirim ke {dev['name']}{via}.", waking=dev["id"])

    def do_wake_group(self, form, user, ip):
        group = form.get("group", "")
        devs = [d for d in user_devices(user) if clean_group(d.get("group")) == group]
        if len(devs) < 2:
            return self.back("/", "Kategori tidak dikenal.", True)
        with WAKE_JOB_LOCK:
            if WAKE_JOB.get("running"):
                return self.back("/", f"Masih menghidupkan {WAKE_JOB['group']}. Tunggu selesai atau klik Hentikan.", True)
            WAKE_JOB.update(running=True, group=group, ids=[], done=0, start=time.time(), by=user, stop=False,
                            gap=int(CFG.get("wake_gap", 10)))
        try:
            st = all_status(devs)
        except Exception:
            st = {}
        todo = [d for d in devs if st.get(d["id"]) is not True]
        if not todo:
            WAKE_JOB.update(running=False)
            return self.back("/", f"Semua komputer di {group} sudah menyala.")
        WAKE_JOB.update(ids=[d["id"] for d in todo], start=time.time())
        threading.Thread(target=wake_group_run, args=(todo, user, ip), daemon=True).start()
        end = time.strftime("%H:%M", time.localtime(time.time() + (len(todo) - 1) * WAKE_JOB["gap"]))
        return self.back("/", f"Menghidupkan {len(todo)} komputer di {group} bergantian, jeda {WAKE_JOB['gap']} detik "
                              f"(selesai sekitar {end})." + (f" {len(devs) - len(todo)} yang sudah menyala dilewati." if len(todo) < len(devs) else ""))

    def do_shutdown_group(self, form, user, ip):
        group = form.get("group", "")
        devs = [d for d in user_devices(user) if clean_group(d.get("group")) == group and d.get("agent_secret") and d.get("ip")]
        if len(devs) < 2:
            return self.back("/", "Kategori tidak dikenal.", True)
        if WAKE_JOB.get("running") and WAKE_JOB.get("group") == group:
            WAKE_JOB["stop"] = True  # jangan sampai komputer dihidupkan lagi oleh antrean Hidupkan semua
        try:
            st = all_status(devs)
        except Exception:
            st = {}
        todo = [d for d in devs if st.get(d["id"]) is not False]  # yang mati dilewati; tidak pasti tetap dicoba
        if not todo:
            return self.back("/", f"Semua komputer di {group} sudah mati.")

        def run():
            def one(d):
                try:
                    agent_shutdown(d, user)
                    WAKE_COOLDOWN["stop:" + d["id"]] = time.time()
                    return None
                except Exception as e:
                    return f"{d['name']} ({agent_error(e)})"
            with ThreadPoolExecutor(max_workers=min(8, len(todo))) as ex:
                fails = [f for f in ex.map(one, todo) if f]
            write_log(user, "matikan-semua", f"{group}: {len(todo) - len(fails)}/{len(todo)} komputer"
                      + (f", gagal: {', '.join(fails)}" if fails else ""), ip)
        threading.Thread(target=run, daemon=True).start()
        return self.back("/", f"Perintah Matikan dikirim ke {len(todo)} komputer di {group}; mati dalam ±{SHUTDOWN_DELAY} detik. "
                              "Hasilnya tercatat di Aktivitas.")

    def do_shutdown(self, form, user, ip):
        dev = next((d for d in CFG.get("devices", []) if d["id"] == form.get("id")), None)
        if dev and not can_access(user, dev):
            return self.back("/", "Komputer tidak dikenal.", True)
        if not dev or not dev.get("agent_secret") or not dev.get("ip"):
            return self.back("/", "Komputer ini belum dipasangi agen Matikan.", True)
        key = "stop:" + dev["id"]
        if time.time() - WAKE_COOLDOWN.get(key, 0) < 10:
            return self.back("/", "Perintah baru saja dikirim, tunggu sebentar.", stopping=dev["id"])
        try:
            agent_shutdown(dev, user)
        except Exception as e:
            return self.back("/", f"Gagal mematikan {dev['name']}: {agent_error(e)}.", True)
        WAKE_COOLDOWN[key] = time.time()
        write_log(user, "matikan", dev["id"], ip)
        return self.back("/", f"{dev['name']} akan mati dalam {SHUTDOWN_DELAY} detik.", stopping=dev["id"])

    # ---------------- server / VM
    def do_vm_add(self, form, user, ip):
        name, host = form.get("name", "").strip(), form.get("host", "").strip()
        orig = form.get("orig", "")
        keep = {"f_name": name, "f_host": host, "f_port": form.get("port", "22"), **({"edit": orig} if orig else {})}
        try:
            port = int(form.get("port") or 22)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            return self.back("/servers", "Port SSH harus angka 1–65535.", True, **keep)
        if not name or len(name) > 60 or not re.fullmatch(r"[A-Za-z0-9.-]{1,100}", host):
            return self.back("/servers", "Isi nama dan IP/host VM yang valid.", True, **keep)
        if orig:
            vm = next((v for v in CFG["vms"] if v["id"] == orig), None)
            if not vm:
                return self.back("/servers", "VM tidak ditemukan.", True)
            if vm_job_running(vm["id"]):
                return self.back("/servers", "Tunggu proses di VM ini selesai dulu.", True, **keep)
            moved = (vm["host"], int(vm.get("port", 22))) != (host, port)
            vm.update(name=name, host=host, port=port)
            save_config(CFG)
            write_log(user, "ubah-vm", vm["id"], ip)
            return self.back("/servers", f"{name} disimpan." + (" Klik Cek untuk memastikan panel bisa menjangkau alamat barunya." if moved else ""))
        vid = slugify(name)
        base, i = vid, 2
        while any(v["id"] == vid for v in CFG["vms"]):
            vid, i = f"{base}-{i}", i + 1
        CFG["vms"].append({"id": vid, "name": name, "host": host, "port": port, "user": "root"})
        save_config(CFG)
        write_log(user, "tambah-vm", vid, ip)
        self.redirect("/servers?" + urlencode({"install": vid, "tok": new_vm_token(vid)}) + "#install")

    def do_vm_install(self, form, user, ip):
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        if not vm:
            return self.back("/servers", "VM tidak ditemukan.", True)
        if not os.path.exists(VM_TEMPLATE):
            return self.back("/servers", "File vm-update.sh tidak ada di server — jalankan ulang install.sh.", True)
        try:
            ensure_ssh_key()
        except Exception as e:
            return self.back("/servers", f"Gagal membuat kunci SSH panel: {e}. Pastikan openssh-client terpasang (jalankan ulang install.sh).", True)
        self.redirect("/servers?" + urlencode({"install": vm["id"], "tok": new_vm_token(vm["id"])}) + "#install")

    def do_vm_delete(self, form, user, ip):
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        if not vm:
            return self.back("/servers", "VM tidak ditemukan.", True)
        if vm_job_running(vm["id"]):
            return self.back("/servers", "Tunggu proses di VM ini selesai dulu.", True)
        CFG["vms"] = [v for v in CFG["vms"] if v["id"] != vm["id"]]
        save_config(CFG)
        with VM_LOCK:
            VMSTATE.pop(vm["id"], None)
            save_vmstate()
        write_log(user, "hapus-vm", vm["id"], ip)
        return self.back("/servers", f"{vm['name']} dihapus dari panel.")

    def do_vm_interval(self, form, user, ip):
        try:
            h = float(form.get("hours") or 0)
            if not 0 <= h <= 168:
                raise ValueError
        except ValueError:
            return self.back("/servers", "Isi 0–168 jam.", True)
        CFG["vm_check_hours"] = int(h) if h == int(h) else h
        save_config(CFG)
        return self.back("/servers", "Cek otomatis dimatikan." if h == 0 else f"VM dicek otomatis setiap {CFG['vm_check_hours']} jam.")

    def do_vm_check(self, form, user, ip):
        if form.get("id") == "semua":
            dest = "/" if form.get("back") == "home" else "/servers"
            if not check_all_begin(user):
                return self.back(dest, "Cek semua masih berjalan — lihat tanda di tiap server.")
            threading.Thread(target=check_all_vms, kwargs={"only_due": False, "track": True}, daemon=True).start()
            return self.back(dest, f"Cek semua dimulai ({len(CFG['vms'])} server). Tanda di tiap server menunjukkan mana yang sudah dicek.")
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        if not vm:
            return self.back("/servers", "VM tidak ditemukan.", True)
        if vm_job_running(vm["id"]):
            return self.back("/servers", "Sedang ada proses di VM ini.", True)
        try:
            ensure_ssh_key()
        except Exception as e:
            return self.back("/servers", f"Gagal membuat kunci SSH panel: {e}", True)
        err = vm_check(vm, user)
        if err:
            return self.back("/servers", f"{vm['name']}: {err}", True)
        d = VMSTATE[vm["id"]].get("data", {})
        parts = [f"{d.get('upgradable', 0)} pembaruan OS"]
        if d.get("app"):
            parts.append(f"{d.get('app_behind', '?')} commit baru")
        return self.back("/servers", f"{vm['name']} dicek: " + ", ".join(parts) + ".")

    def lan_direct(self):
        """True bila permintaan datang langsung dari jaringan lokal / VPN (bukan lewat reverse proxy / internet)."""
        if any(self.headers.get(h) for h in ("X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Forwarded-Host")):
            return False
        if self.client_address[0] in CFG.get("proxy_ips", []):
            return False  # semua yang lewat reverse proxy (subdomain) dianggap dari luar
        try:
            a = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        return a.is_private or a.is_loopback or a in CGNAT  # CGNAT: VPN seperti Tailscale

    def term_session(self, user, tok, sid, ended_ok=False):
        if not user or not is_admin(user) or not self.lan_direct():
            return None
        t = TERMS.get(sid)
        if not t or t.owner != tok_hash(tok):
            return None
        if ended_ok and not t.alive:  # hanya untuk membaca pesan penutup sesi yang sudah selesai
            return t
        return t if term_unlocked(tok) else None

    def do_terminal_api(self, path, raw, form, user, tok):
        if not user or not is_admin(user):
            return self._send(401, '{"error":"login"}', "application/json")
        if not hmac.compare_digest(self.headers.get("X-CSRF", ""), csrf_for(tok)):
            return self._send(403, '{"error":"csrf"}', "application/json")
        if not self.lan_direct():
            return self._send(403, '{"error":"Terminal hanya dari jaringan sekolah."}', "application/json")
        if not term_unlocked(tok):
            return self._send(200 if path == "/terminal/open" else 403,
                              '{"relogin":true,"error":"Sesi login terminal habis."}', "application/json")
        q = parse_qs(urlparse(self.path).query)
        if path == "/terminal/open":
            vm = next((v for v in CFG["vms"] if v["id"] == form.get("vm") and v.get("terminal")), None)
            if not vm:
                return self._send(200, json.dumps({"error": "VM ini belum diizinkan terminal."}), "application/json")
            tu = ((VMSTATE.get(vm["id"]) or {}).get("data") or {}).get("term_user")
            if not tu:  # tanyakan langsung ke VM (cepat), tanpa harus klik Cek dulu
                tu = vm_term_user(vm)
            if not tu:
                hv = int(((VMSTATE.get(vm["id"]) or {}).get("data") or {}).get("version") or 0)
                msg = ("wol-update di VM ini perlu diperbarui. Di menu Server klik Perbarui wol-update pada VM ini, lalu buka terminal lagi."
                       if hv >= VM_SELF_UPDATE_MIN else
                       "wol-update di VM ini versi lama. Di menu Server: Lainnya → Pasang ulang, lalu jalankan perintahnya di VM lewat sudo -i.")
                return self._send(200, json.dumps({"error": msg}), "application/json")
            vm = {**vm, "user": tu}  # masuk sebagai user biasa di VM, bukan root
            try:
                ensure_term_key()
                who = term_unlocked(tok)
                t = TermSession(vm, who, tok)
                t.resize(int(form.get("rows") or 30), int(form.get("cols") or 100))
            except Exception as e:
                return self._send(200, json.dumps({"error": f"Gagal membuka SSH: {e}"}), "application/json")
            with TERMS_LOCK:
                TERMS[t.id] = t
            write_log(who, "terminal", f"{vm['id']}:{vm['name']}", self.client_ip())
            return self._send(200, json.dumps({"sid": t.id}), "application/json")
        sid = q.get("sid", [""])[0] or form.get("sid", "")
        t = self.term_session(user, tok, sid)
        if not t:
            return self._send(403, '{"error":"sesi"}', "application/json")
        if path == "/terminal/in":
            t.write(raw[:65536])
        elif path == "/terminal/resize":
            try:
                t.resize(int(form.get("rows") or 30), int(form.get("cols") or 100))
            except ValueError:
                pass
        elif path == "/terminal/close":
            t.last = time.time()
            t.close()
        else:
            return self._send(404, "{}", "application/json")
        return self._send(200, '{"ok":true}', "application/json")

    def do_vm_terminal_toggle(self, form, user, ip):
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        if not vm:
            return self.back("/servers", "VM tidak ditemukan.", True)
        vm["terminal"] = not vm.get("terminal")
        if vm["terminal"]:
            try:
                ensure_term_key()
            except Exception as e:
                vm["terminal"] = False
                return self.back("/servers", f"Gagal membuat kunci terminal: {e}", True)
        else:  # tutup sesi yang masih terbuka ke VM ini
            for t in list(TERMS.values()):
                if t.vm["id"] == vm["id"]:
                    t.close()
        save_config(CFG)
        write_log(user, "terminal-izin" if vm["terminal"] else "terminal-cabut", f"{vm['id']}:{vm['name']}", ip)
        self.redirect("/servers?" + urlencode({"install": vm["id"], "tok": new_vm_token(vm["id"]),
                                               "msg": ("Terminal diizinkan di panel. " if vm["terminal"] else "Izin terminal dicabut di panel. ")
                                               + "Jalankan perintah di bawah pada VM itu agar kuncinya ikut diperbarui."}) + "#install")

    def do_vm_run(self, form, user, ip):
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        action = form.get("action", "")
        if not vm or action not in ("os-upgrade", "app-update", "reboot", "self-update"):
            return self.back("/servers", "Permintaan tidak valid.", True)
        if vm_job_running(vm["id"]):
            return self.back("/servers", "Sedang ada proses di VM ini.", True)
        run_vm_job(vm, action, user)
        return self.redirect(f"/servers#vm-{quote(vm['id'])}")

    def do_vm_install_app(self, form, user, ip):
        vm = next((v for v in CFG["vms"] if v["id"] == form.get("id")), None)
        app = form.get("app", "")
        if not vm or app not in APP_NAMES:
            return self.back("/servers", "Permintaan tidak valid.", True)
        if vm_job_running(vm["id"]):
            return self.back("/servers", "Sedang ada proses di VM ini.", True)
        d = (VMSTATE.get(vm["id"]) or {}).get("data") or {}
        if d.get("fresh") != "1" or d.get("app"):
            return self.back("/servers", "Pasang aplikasi hanya untuk VM baru yang masih kosong. Klik Cek dulu.", True)
        write_log(user, "vm-pasang-aplikasi", f"{vm['id']}:{app}", ip)
        run_vm_job(vm, f"app-install {app}", user)  # wol-update di VM memeriksa lagi syarat VM baru
        return self.redirect(f"/servers#vm-{quote(vm['id'])}")

    # ---------------- aplikasi
    def apps_back(self, form, msg, err=False):
        dev = form.get("back") or form.get("dev_back") or ""
        return self.back("/apps", msg, err, **({"dev": dev} if dev else {}))

    def do_apps_scan(self, form, user, ip):
        target = form.get("dev", "")
        if target == "semua":
            write_log(user, "pindai", "semua", ip)
            threading.Thread(target=scan_all, args=(user,), daemon=True).start()
            return self.back("/apps", "Pemindaian semua komputer berjalan di latar belakang. Muat ulang halaman ini dalam 1–2 menit.")
        dev = next((d for d in CFG["devices"] if d["id"] == target), None)
        if not dev or not dev.get("agent_secret"):
            return self.apps_back(form, "Komputer ini belum dipasangi agen.", True)
        write_log(user, "pindai", dev["id"], ip)
        msg = scan_device(dev, user)
        err = bool((SCANS.get(dev["id"]) or {}).get("error"))
        return self.apps_back(form, msg, err)

    def do_apps_uninstall(self, form, user, ip):
        dev = next((d for d in CFG["devices"] if d["id"] == form.get("dev")), None)
        app_id = form.get("app", "")
        app = next((a for a in (SCANS.get(dev["id"]) or {}).get("apps", []) if a.get("id") == app_id), None) if dev else None
        home = form.get("back") == "home"
        back = {"dev": form["back"]} if form.get("back") and not home else {}
        dest = "/" if home else "/apps"
        if not dev or not dev.get("agent_secret") or not app:
            return self.back(dest, "Aplikasi tidak ditemukan. Pindai ulang komputer ini.", True, **back)
        if dev["id"] in SCAN_BUSY:
            return self.back(dest, "Komputer ini sedang diproses, coba sebentar lagi.", True, **back)
        SCAN_BUSY.add(dev["id"])
        try:
            ok, msg = uninstall_app(dev, app_id, user)
        finally:
            SCAN_BUSY.discard(dev["id"])
        return self.back(dest, msg, not ok, **back)

    def do_apps_dismiss(self, form, user, ip):
        dev_id, app_id = form.get("dev", ""), form.get("app", "")
        with SCAN_LOCK:
            sd = SCANS.get(dev_id)
            f = (sd or {}).get("failed", {}).pop(app_id, None)
            if sd is not None and app_id not in sd.setdefault("dismissed", []):
                sd["dismissed"].append(app_id)
            save_scans()
        name = (f or {}).get("name", "Aplikasi")
        return self.back("/", f"{name} diabaikan dan tidak akan dihapus otomatis lagi di komputer ini.")

    def do_rule_add(self, form, user, ip):
        pattern = clean_text(form.get("pattern", ""))
        literal = re.sub(r"[*?\s]", "", pattern)
        back = {"dev": form["dev"]} if form.get("dev") else {}
        if len(literal) < 3 or len(pattern) > 80:
            return self.back("/apps", "Aturan minimal 3 huruf (selain tanda *).", True, **back)
        if any(r["pattern"].lower() == pattern.lower() for r in CFG["app_rules"]):
            return self.back("/apps", f"Aturan '{pattern}' sudah ada.", True, **back)
        mode = form.get("mode")
        auto, block = mode == "auto", mode == "block"
        CFG["app_rules"].append({"id": secrets.token_hex(4), "pattern": pattern, "auto": auto, "block": block})
        save_config(CFG)
        write_log(user, "aturan-aplikasi", pattern, ip)
        threading.Thread(target=self.auto_now, daemon=True).start()
        msg = f"Aturan '{pattern}' ditambahkan" + (" — aplikasi yang cocok dihapus di latar belakang." if auto else
                                                  " — aplikasi yang cocok diblokir di latar belakang." if block else ".")
        return self.back("/apps", msg, **back)

    @staticmethod
    def auto_now():
        for d in list(CFG["devices"]):
            if d.get("agent_secret") and d.get("ip") and d["id"] in SCANS and d["id"] not in SCAN_BUSY and agent_ping(d)[0]:
                SCAN_BUSY.add(d["id"])
                try:
                    run_auto_rules(d)
                    sync_blocks(d)
                finally:
                    SCAN_BUSY.discard(d["id"])

    def do_rule_toggle(self, form, user, ip):
        r = next((r for r in CFG["app_rules"] if r["id"] == form.get("rid")), None)
        if not r:
            return self.back("/apps", "Aturan tidak ditemukan.", True)
        mode = form.get("mode") if form.get("mode") in RULE_MODES else ("report" if r.get("auto") else "auto")
        r["auto"], r["block"] = mode == "auto", mode == "block"
        save_config(CFG)
        write_log(user, "aturan-aplikasi", r["pattern"], ip)
        threading.Thread(target=self.auto_now, daemon=True).start()
        return self.back("/apps", f"Aturan '{r['pattern']}' sekarang: {RULE_MODES[mode]}.")

    def do_rule_delete(self, form, user, ip):
        r = next((r for r in CFG["app_rules"] if r["id"] == form.get("rid")), None)
        if not r:
            return self.back("/apps", "Aturan tidak ditemukan.", True)
        CFG["app_rules"] = [x for x in CFG["app_rules"] if x["id"] != r["id"]]
        save_config(CFG)
        write_log(user, "aturan-aplikasi", r["pattern"], ip)
        threading.Thread(target=self.auto_now, daemon=True).start()  # blokir dari aturan ini dilepas
        return self.back("/apps", f"Aturan '{r['pattern']}' dihapus.")

    def do_scan_interval(self, form, user, ip):
        try:
            m = int(form.get("minutes") or 0)
            if not 0 <= m <= 1440:
                raise ValueError
        except ValueError:
            return self.back("/apps", "Isi 0–1440 menit.", True)
        CFG["scan_minutes"] = m
        CFG["scan_on_boot"] = form.get("boot") == "1"
        save_config(CFG)
        boot = " dan setiap baru menyala" if CFG["scan_on_boot"] else ""
        return self.back("/apps", (f"Jadwal pindai dimatikan{'; komputer tetap dipindai setiap baru menyala' if boot else ''}." if m == 0
                                  else f"Komputer dipindai otomatis setiap {m} menit{boot}."))

    def do_agent(self, form, user, ip):
        dev = next((d for d in CFG["devices"] if d["id"] == form.get("id")), None)
        if not dev:
            return self.back("/settings", "Komputer tidak ditemukan.", True)
        if not dev.get("ip"):
            return self.back("/settings", "Isi dulu IP komputer (Ubah) sebelum memasang agen.", True)
        if not os.path.exists(AGENT_TEMPLATE):
            return self.back("/settings", "File windows-agent.ps1 tidak ada di server — jalankan ulang install.sh.", True)
        if not dev.get("agent_secret"):
            dev["agent_secret"] = secrets.token_hex(32)
            dev.setdefault("agent_port", AGENT_PORT)
        dev.pop("agent_version", None)  # dicek ulang setelah dipasang
        save_config(CFG)
        write_log(user, "token-agen", dev["id"], ip)
        self.redirect("/settings?" + urlencode({"agent": dev["id"], "tok": new_agent_token(dev["id"])}) + "#agent")

    def do_agent_remove(self, form, user, ip):
        dev = next((d for d in CFG["devices"] if d["id"] == form.get("id")), None)
        if not dev:
            return self.back("/settings", "Komputer tidak ditemukan.", True)
        dev.pop("agent_secret", None)
        dev.pop("agent_port", None)
        dev.pop("agent_version", None)
        for t, (did, _) in list(AGENT_TOKENS.items()):
            if did == dev["id"]:
                AGENT_TOKENS.pop(t, None)
        save_config(CFG)
        write_log(user, "lepas-agen", dev["id"], ip)
        return self.back("/settings", f"Agen dilepas dari {dev['name']}. Untuk menghapus dari Windows, lihat README.")

    def do_account(self, form, user, ip):
        rec = CFG["users"][user]
        if not check_password(form.get("old", ""), rec["hash"]):
            return self.back("/account", "Password lama salah.", True)
        p1, p2 = form.get("p1", ""), form.get("p2", "")
        if len(p1) < 8 or p1 != p2:
            return self.back("/account", "Password baru minimal 8 karakter dan harus sama di kedua kolom.", True)
        with CFG_LOCK:
            rec["hash"] = hash_password(p1)
            rec["sv"] = rec.get("sv", 0) + 1
            save_config(CFG)
        write_log(user, "ganti-password", user, ip)
        # sesi lama tidak berlaku lagi -> beri sesi baru untuk perangkat ini
        return self.redirect("/account?" + urlencode({"msg": "Password berhasil diganti."}),
                             [self.cookie_header(make_session(user), int(CFG.get("session_hours", 12)) * 3600)])

    def do_join(self, tok, raw, ip):
        reply = lambda t: self._send(200, t, "text/plain; charset=utf-8")
        kind, j = join_by_token(tok)
        if not j:
            return reply("Perintah sudah kedaluwarsa atau dicabut. Buat ulang di panel.")
        if not self.lan_direct():
            return reply("Pendaftaran hanya dari jaringan sekolah.")
        if not os.path.exists(AGENT_TEMPLATE):
            return reply("File windows-agent.ps1 tidak ada di panel. Jalankan ulang install.sh.")
        try:
            data = json.loads(raw.decode("utf-8-sig"))
            assert isinstance(data, dict)
        except Exception:
            return reply("Data pendaftaran tidak valid.")
        with CFG_LOCK:
            ent, err = register_pending(data, ip, kind, j)
        if err:
            return reply(f"Gagal: {err}.")
        write_log("-", "daftar-komputer", f"{ent['host']} {ent['ip']}", ip)
        return reply(agent_script(ent))

    def do_wallpaper_upload(self, n):
        user, tok = self.session()
        if not user or not is_admin(user):
            return self.redirect("/login")
        if n > WP_MAX + 64 * 1024:
            return self.back("/wallpaper", "File terlalu besar (maksimal 16 MB).", True)
        raw = self.rfile.read(n)
        try:
            form, files = parse_multipart(self.headers.get("Content-Type", ""), raw)
        except Exception:
            return self.back("/wallpaper", "Unggahan tidak terbaca.", True)
        if not hmac.compare_digest(form.get("csrf", ""), csrf_for(tok)):
            return self._send(403, page("Ditolak", '<p>Sesi kedaluwarsa, silakan <a href="/wallpaper">muat ulang halaman</a>.</p>'))
        fname, data = files.get("file", ("", b""))
        info = image_info(data) if data else None
        if not info:
            return self.back("/wallpaper", "File harus gambar JPG atau PNG.", True)
        ext, w, h = info
        sha = hashlib.sha256(data).hexdigest()
        name = clean_text(form.get("name"))[:60] or clean_text(os.path.splitext(os.path.basename(fname or ""))[0])[:60] or "Wallpaper"
        with CFG_LOCK:
            if any(x["id"] == sha for x in CFG.setdefault("wallpapers", [])):
                return self.back("/wallpaper", "Gambar yang sama sudah ada di pustaka.", True)
            os.makedirs(WP_DIR, exist_ok=True)
            tmp = os.path.join(WP_DIR, sha + ".tmp")
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, os.path.join(WP_DIR, f"{sha}.{ext}"))
            CFG["wallpapers"].append({"id": sha, "ext": ext, "name": name, "w": w, "h": h, "size": len(data), "time": int(time.time())})
            save_config(CFG)
        write_log(user, "wallpaper-unggah", name, self.client_ip())
        small = " Ukurannya kecil, bisa tampak pecah di layar besar." if w and w < 1280 else ""
        return self.back("/wallpaper", f"{name} diunggah ({w}×{h}).{small}")

    def send_installer(self, it):
        try:
            f = open(inst_path(it), "rb")
        except (OSError, TypeError):
            return self._send(404, "Tidak ditemukan")
        with f:
            size = os.fstat(f.fileno()).st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(it['file'])}")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                self.wfile.flush()
                self.connection.sendfile(f)
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                self.close_connection = True

    def do_inst_upload(self, n):
        def reply(code, **d):
            if code != 200:
                self.close_connection = True  # sisa isi unggahan tidak dibaca
            return self._send(code, json.dumps(d), "application/json")
        user, tok = self.session()
        if not user or not is_admin(user):
            return reply(401, msg="Sesi habis, silakan login ulang.")
        if not hmac.compare_digest(self.headers.get("X-CSRF", ""), csrf_for(tok)):
            return reply(403, msg="Sesi kedaluwarsa, muat ulang halaman.")
        name = os.path.basename(unquote(self.headers.get("X-File-Name", "")).replace("\\", "/"))
        ext = os.path.splitext(name)[1].lower().lstrip(".")
        if ext not in ("exe", "msi"):
            return reply(400, msg="File harus .exe atau .msi.")
        if n <= 0 or n > INST_MAX:
            return reply(413, msg=f"Ukuran file tidak valid (maks. {fmt_bytes(INST_MAX)}).")
        os.makedirs(INST_DIR, exist_ok=True)
        free = shutil.disk_usage(INST_DIR).free
        if free < n + 512 * 1024 ** 2:
            return reply(507, msg=f"Ruang disk server kurang: sisa {fmt_bytes(free)}, perlu {fmt_bytes(n)}.")
        tmp = os.path.join(INST_DIR, f"unggah-{secrets.token_hex(6)}.tmp")
        h, head, left = hashlib.sha256(), bytearray(), n
        try:
            with open(tmp, "wb") as f:
                while left:
                    chunk = self.rfile.read(min(1 << 20, left))
                    if not chunk:
                        raise OSError("putus")
                    f.write(chunk)
                    h.update(chunk)
                    left -= len(chunk)
                    if len(head) < 8 << 20:
                        head += chunk[:(8 << 20) - len(head)]
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            return reply(400, msg="Unggahan terputus.")
        sha = h.hexdigest()
        kind, args, sure = detect_installer(bytes(head), ext)
        title = clean_text(os.path.splitext(name)[0])[:80] or "Installer"
        with CFG_LOCK:
            if any(x["id"] == sha for x in CFG.setdefault("installers", [])):
                os.remove(tmp)
                return reply(409, msg="Installer yang sama sudah ada di server.")
            os.replace(tmp, os.path.join(INST_DIR, f"{sha}.{ext}"))
            CFG["installers"].append({"id": sha, "ext": ext, "name": title, "file": clean_text(name)[:120], "size": n,
                                      "kind": kind, "args": args, "sure": sure, "minutes": 30, "time": int(time.time()), "by": user})
            save_config(CFG)
        write_log(user, "installer-unggah", f"{title} ({fmt_bytes(n)})", self.client_ip())
        msg = f"{title} diunggah ({fmt_bytes(n)}, {kind})."
        if not sure:
            msg += " Jenis installer tidak dikenali: periksa perintah senyapnya sebelum dipasang."
        return reply(200, ok=True, go="/pasang?" + urlencode({"msg": msg, **({} if sure else {"err": "1"})}))

    def do_pasang(self, path, form, user, ip):
        if path == "/pasang/edit":
            with CFG_LOCK:
                it = next((x for x in CFG.get("installers", []) if x["id"] == form.get("id")), None)
                if not it:
                    return self.back("/pasang", "Installer tidak ditemukan.", True)
                it["args"] = clean_text(form.get("args"))[:300]
                try:
                    it["minutes"] = max(5, min(180, int(form.get("minutes") or 30)))
                except ValueError:
                    pass
                it["sure"] = True  # sudah diperiksa admin
                save_config(CFG)
            write_log(user, "installer-ubah", f"{it['name']}: {it['args']}", ip)
            return self.back("/pasang", f"Perintah senyap {it['name']} disimpan.")
        if path == "/pasang/delete":
            with INST_LOCK:
                used = any(j["inst"] == form.get("id") and not job_done(j) for j in INSTALL["jobs"])
            if used:
                return self.back("/pasang", "Installer masih dipakai pemasangan yang berjalan. Batalkan antreannya dulu.", True)
            with CFG_LOCK:
                it = next((x for x in CFG.get("installers", []) if x["id"] == form.get("id")), None)
                if not it:
                    return self.back("/pasang", "Installer tidak ditemukan.", True)
                CFG["installers"].remove(it)
                save_config(CFG)
            try:
                os.remove(inst_path(it))
            except OSError:
                pass
            write_log(user, "installer-hapus", it["name"], ip)
            return self.back("/pasang", f"{it['name']} dihapus dari server.")
        if path == "/pasang/start":
            it = next((x for x in CFG.get("installers", []) if x["id"] == form.get("inst")), None)
            if not it:
                return self.back("/pasang", "Pilih installer dulu.", True)
            devs = [d for d in CFG.get("devices", []) if form.get(f"dev_{d['id']}") == "1" and d.get("agent_secret") and d.get("ip")]
            if not devs:
                return self.back("/pasang", "Pilih minimal satu komputer.", True)
            now = int(time.time())
            job = {"id": secrets.token_hex(8), "inst": it["id"], "ext": it["ext"], "size": it["size"], "name": it["name"],
                   "args": it["args"], "minutes": int(it.get("minutes") or 30), "by": user, "time": now,
                   "targets": {d["id"]: {"state": "antre", "msg": "", "t": now} for d in devs}}
            with INST_LOCK:
                INSTALL["jobs"].append(job)
                done = [j for j in INSTALL["jobs"] if job_done(j)]
                for j in done[:max(0, len(done) - 20)]:  # riwayat secukupnya
                    INSTALL["jobs"].remove(j)
                save_install()
            INST_WAKE.set()
            write_log(user, "pasang-mulai", f"{it['name']} → {len(devs)} komputer", ip)
            return self.back("/pasang", f"{it['name']} mulai dipasang di {len(devs)} komputer.")
        if path in ("/pasang/cancel", "/pasang/retry", "/pasang/forget"):
            with INST_LOCK:
                job = next((j for j in INSTALL["jobs"] if j["id"] == form.get("job")), None)
                if not job:
                    return self.back("/pasang", "Pemasangan tidak ditemukan.", True)
                now, n = int(time.time()), 0
                if path == "/pasang/forget":
                    if not job_done(job):
                        return self.back("/pasang", "Pemasangan masih berjalan.", True)
                    INSTALL["jobs"].remove(job)
                for t in job["targets"].values():
                    if path == "/pasang/cancel" and t["state"] == "antre":
                        t.update(state="batal", msg="dibatalkan", t=now)
                        n += 1
                    elif path == "/pasang/retry" and t["state"] in ("gagal", "batal"):
                        t.update(state="antre", msg="", t=now, tries=0, pct=None)
                        n += 1
                if path == "/pasang/retry":
                    job["time"], job["end"] = now, None
                    it = next((x for x in CFG.get("installers", []) if x["id"] == job["inst"]), None)
                    if not it:
                        return self.back("/pasang", "Installer-nya sudah dihapus dari server.", True)
                    job["args"], job["minutes"] = it["args"], int(it.get("minutes") or 30)  # pakai perintah terbaru
                elif job_done(job) and not job.get("end"):
                    job["end"] = now
                save_install()
            INST_WAKE.set()
            if path == "/pasang/forget":
                return self.back("/pasang", "Dihapus dari riwayat.")
            write_log(user, "pasang-batal" if path == "/pasang/cancel" else "pasang-ulang", f"{job['name']} ({n} komputer)", ip)
            return self.back("/pasang", f"{n} komputer dibatalkan." if path == "/pasang/cancel" else f"{n} komputer diulang.")
        return self._send(404, page("Tidak ditemukan", "<p>Halaman tidak ada.</p>"))

    def do_discover_add(self, form, user, ip):
        r = next((x for x in DISCOVERY.get("found", []) if x["ip"] == form.get("ip")), None)
        if not r:
            return self.back("/settings", "Data pencarian sudah tidak ada. Klik Cari lagi.", True)
        net = ipaddress.IPv4Network(f"{r['ip']}/{r.get('prefix') or 24}", strict=False)
        if r["status"] == "ipchange":
            dev = next((d for d in CFG["devices"] if d["id"] == r["dev_id"]), None)
            if not dev:
                return self.back("/settings", "Komputer tidak ditemukan.", True)
            old_net, custom = dev_network(dev), dev.get("broadcast")
            keep = custom and old_net and custom != str(old_net.broadcast_address) and old_net == net
            dev.update(ip=r["ip"], prefix=net.prefixlen, broadcast=custom if keep else subnet_wol_addr(net, dev))
            msg = f"IP {dev['name']} diperbarui: {r['old_ip'] or '-'} → {r['ip']}."
            write_log(user, "perbarui-ip", f"{dev['id']} {r['old_ip']}→{r['ip']}", ip)
        elif r["status"] == "pending":
            ent = next((p for p in CFG["pending"] if p["mac"] == r["pend_mac"]), None)
            if not ent:
                return self.back("/settings", "Sudah tidak ada di daftar tunggu.", True)
            ent.update(ip=r["ip"], prefix=net.prefixlen)
            dev, _ = approve_pending(ent)
            msg = f"{dev['name']} ditambahkan."
            write_log(user, "tambah-dari-skrip", dev["id"], ip)
        elif r["status"] == "new":
            if any(d["mac"] == r["mac"] for d in CFG["devices"]):
                return self.back("/settings", "MAC itu sudah ada di panel.", True)
            name = clean_text(form.get("name"))[:60] or r.get("host") or r["ip"]
            base = slugify(name)[:28]
            did, i = base, 2
            while any(d["id"] == did for d in CFG["devices"]):
                did, i = f"{base}-{i}", i + 1
            # agen sudah ada tapi kuncinya tidak dikenal panel: port agen dipakai untuk cek status
            dk = DISCOVERY.get("kind", "lab")
            dev = {"id": did, "name": name, "kind": dk, "group": clean_group(DISCOVERY.get("group") or KIND_GROUP[dk]), "mac": r["mac"],
                   "ip": r["ip"], "prefix": net.prefixlen, "broadcast": subnet_wol_addr(net), "port": 9,
                   "check_ports": [AGENT_PORT], "remote_url": DEFAULT_REMOTE}
            CFG["devices"].append(dev)
            msg = (f"{name} ditambahkan (Hidupkan & status sudah bisa). Untuk Matikan dan pindai aplikasi, "
                   f"klik Pasang agen pada {name} karena kunci agen lamanya tidak dikenal panel.")
            write_log(user, "tambah-dari-jaringan", did, ip)
        else:
            return self.back("/settings", "Komputer ini tidak perlu ditambahkan dari sini.", True)
        r["status"] = "known"
        r.setdefault("dev_name", r.get("host") or r["ip"])
        save_config(CFG)
        return self.redirect("/settings?" + urlencode({"msg": msg, "tab": KIND_TAB[DISCOVERY.get("kind", "lab")]}) + "#discover")

    def do_pending_add(self, form, user, ip):
        mac = form.get("mac", "")
        ents = [p for p in CFG["pending"] if dev_kind(p) == self.form_kind] if mac == "semua" else [p for p in CFG["pending"] if p["mac"] == mac]
        if not ents:
            return self.back("/settings", "Komputer tidak ada di daftar tunggu.", True)
        names = []
        for e in ents:
            dev, new = approve_pending(e, form.get("name", "") if mac != "semua" else "")
            names.append(dev["name"] + ("" if new else " (diperbarui)"))
            write_log(user, "tambah-dari-skrip" if new else "perbarui-dari-skrip", dev["id"], ip)
        save_config(CFG)
        return self.back("/settings", "Ditambahkan: " + ", ".join(names) + ".")

    def do_device_save(self, form, user, ip):
        orig = form.get("orig", "")
        others = [d for d in CFG["devices"] if d["id"] != orig]
        dev, err = build_device(form, others)
        if err:
            keep = {f"f_{k}": form.get(k, "") for k in ("name", "group", "id", "mac", "ip", "subnet", "broadcast", "port", "check_ports", "remote_url")}
            keep["f_kind"] = form.get("set_kind") or form.get("kind") or "desktop"
            if orig:
                keep["edit"] = orig
            return self.back("/settings", err, True, **keep)
        old = next((d for d in CFG["devices"] if d["id"] == orig), None) if orig else None
        if old:
            for k, v in old.items():  # kunci agen, versi agen, wallpaper, dll. tetap dipakai saat data komputer diubah
                dev.setdefault(k, v)
            if old["id"] != dev["id"]:
                with SCAN_LOCK:  # hasil pindai ikut pindah ke ID baru
                    if old["id"] in SCANS:
                        SCANS[dev["id"]] = SCANS.pop(old["id"])
                        save_scans()
            if old["id"] != dev["id"]:
                for t, (did, exp) in list(AGENT_TOKENS.items()):
                    if did == old["id"]:
                        AGENT_TOKENS[t] = (dev["id"], exp)
            CFG["devices"] = [dev if d["id"] == orig else d for d in CFG["devices"]]
            if old["id"] != dev["id"]:
                for rec in CFG["users"].values():
                    if isinstance(rec.get("devices"), list) and old["id"] in rec["devices"]:
                        rec["devices"] = [dev["id"] if x == old["id"] else x for x in rec["devices"]]
            msg = f"{dev['name']} berhasil diperbarui."
        else:
            CFG["devices"].append(dev)
            msg = f"{dev['name']} berhasil ditambahkan."
        save_config(CFG)
        write_log(user, "simpan-perangkat", dev["id"], ip)
        return self.back("/settings", msg, tab=KIND_TAB[dev["kind"]])

    def do_device_delete(self, form, user, ip):
        did = form.get("id", "")
        dev = next((d for d in CFG["devices"] if d["id"] == did), None)
        if not dev:
            return self.back("/settings", "Komputer tidak ditemukan.", True)
        CFG["devices"] = [d for d in CFG["devices"] if d["id"] != did]
        for rec in CFG["users"].values():
            if isinstance(rec.get("devices"), list):
                rec["devices"] = [x for x in rec["devices"] if x != did]
        save_config(CFG)
        write_log(user, "hapus-perangkat", did, ip)
        return self.back("/settings", f"{dev['name']} dihapus.")

    def do_user_save(self, form, user, ip):
        u = form.get("u", "").strip()
        role = "admin" if form.get("role") == "admin" else "user"
        p1, p2 = form.get("p1", ""), form.get("p2", "")
        if not USER_RE.match(u):
            return self.back("/settings", "Nama pengguna 3–32 karakter: huruf, angka, titik, minus, garis bawah.", True, f_u=u, tab="pengguna")
        rec = CFG["users"].get(u)
        if (p1 or p2 or not rec) and (len(p1) < 8 or p1 != p2):
            return self.back("/settings", "Password minimal 8 karakter dan harus sama di kedua kolom.", True, f_u=u, tab="pengguna")
        if rec and rec.get("role") == "admin" and role != "admin" and admin_count() <= 1:
            return self.back("/settings", "Harus ada minimal satu admin.", True, f_u=u, tab="pengguna")
        existed = rec is not None
        new = {"hash": hash_password(p1) if p1 else rec["hash"], "role": role,
               "sv": (rec or {}).get("sv", 0) + (1 if existed and p1 else 0)}
        if role == "user":
            ids = {d["id"] for d in CFG.get("devices", [])}
            new["devices"] = "*" if form.get("all") == "1" else [i for i in (k[4:] for k in form if k.startswith("dev_")) if i in ids]
        CFG["users"][u] = new
        save_config(CFG)
        write_log(user, "simpan-pengguna", u, ip)
        if u == user:  # mengubah akun sendiri -> perbarui sesi
            return self.redirect("/settings?" + urlencode({"msg": "Akun Anda diperbarui.", "tab": "pengguna"}),
                                 [self.cookie_header(make_session(u), int(CFG.get("session_hours", 12)) * 3600)])
        acc = new.get("devices")
        extra = "" if role == "admin" else " Akses: " + ("semua komputer." if acc == "*" else f"{len(acc)} komputer." if acc else "belum ada komputer, centang di Ubah.")
        return self.back("/settings", f"Pengguna {u} {'diperbarui' if existed else 'ditambahkan'}.{extra}", tab="pengguna")

    def do_user_delete(self, form, user, ip):
        u = form.get("u", "")
        if u == user:
            return self.back("/settings", "Tidak bisa menghapus akun sendiri.", True, tab="pengguna")
        rec = CFG["users"].get(u)
        if not rec:
            return self.back("/settings", "Pengguna tidak ditemukan.", True, tab="pengguna")
        if rec.get("role") == "admin" and admin_count() <= 1:
            return self.back("/settings", "Harus ada minimal satu admin.", True, tab="pengguna")
        del CFG["users"][u]
        save_config(CFG)
        write_log(user, "hapus-pengguna", u, ip)
        return self.back("/settings", f"Pengguna {u} dihapus.", tab="pengguna")

    def do_general(self, form, user, ip):
        try:
            hours = int(form.get("session_hours") or 12)
            if not 1 <= hours <= 720:
                raise ValueError
        except ValueError:
            return self.back("/settings", "Lama sesi harus 1–720 jam.", True, tab="umum")
        try:
            gap = int(form.get("wake_gap") or 10)
            if not 2 <= gap <= 300:
                raise ValueError
        except ValueError:
            return self.back("/settings", "Jeda Hidupkan semua harus 2–300 detik.", True, tab="umum")
        ips = [x for x in re.split(r"[,\s]+", form.get("proxy_ips", "")) if x]
        try:
            ips = [str(ipaddress.ip_address(x)) for x in ips]
        except ValueError:
            return self.back("/settings", "IP reverse proxy tidak valid.", True, tab="umum")
        if self.client_address[0] in ips:
            return self.back("/settings", "IP itu adalah IP Anda sekarang; admin akan terkunci. Buka panel langsung lewat IP-nya.", True, tab="umum")
        CFG["proxy_ips"] = ips
        CFG["trust_proxy"] = form.get("trust_proxy") == "1"
        CFG["session_hours"] = hours
        CFG["wake_gap"] = gap
        save_config(CFG)
        write_log(user, "pengaturan-umum", "-", ip)
        return self.back("/settings", "Pengaturan umum disimpan.", tab="umum")

    def do_bm(self, form, user, ip):
        url = form.get("bm_url", "").strip().rstrip("/")
        if url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", url):
            return self.back("/settings", "Alamat Backup Master harus seperti http://192.168.10.32 (tanpa jalur).", True, tab="umum")
        try:
            mins = int(form.get("health_minutes") or 0)
            if not 0 <= mins <= 1440:
                raise ValueError
        except ValueError:
            return self.back("/settings", "Cek aplikasi harus 0–1440 menit.", True, tab="umum")
        key = form.get("bm_key", "").strip()
        if key:
            CFG["bm_key"] = key
        CFG["bm_url"] = url
        if not url:
            CFG["bm_key"] = ""
        CFG["notify"] = {k: form.get(f"n_{k}") == "1" for k in NOTIFY_EVENTS}
        CFG["health_minutes"] = mins
        save_config(CFG)
        write_log(user, "pengaturan-backup-master", url or "-", ip)
        if not bm_ready():
            BM_STATE.clear()
            return self.back("/settings", "Sambungan Backup Master dimatikan." if not url else "Isi juga kunci API.", bool(url), tab="umum")
        bm_refresh()
        if BM_STATE.get("error"):
            return self.back("/settings", f"Tersimpan, tetapi Backup Master: {BM_STATE['error']}.", True, tab="umum")
        return self.back("/settings", f"Tersambung ke Backup Master ({len(BM_STATE.get('apps') or [])} aplikasi).", tab="umum")

    def do_bm_test(self, user, ip):
        if not bm_ready():
            return self.back("/settings", "Sambungkan Backup Master dulu.", True, tab="umum")
        try:
            bm_call("POST", "/api/notifikasi", {"teks": f"🔔 Tes notifikasi dari WOL Panel oleh {user}.", "dari": "WOL Panel"}, timeout=20)
        except RuntimeError as e:
            return self.back("/settings", f"Notifikasi gagal: {e}.", True, tab="umum")
        write_log(user, "tes-notifikasi", "-", ip)
        return self.back("/settings", "Notifikasi tes terkirim — cek Telegram.", tab="umum")


# -------------------------------------------------------------------- CLI
def ask(prompt, default=""):
    v = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    return v or default


def ask_password():
    while True:
        p1 = getpass.getpass("Password (min. 8 karakter): ")
        if len(p1) < 8:
            print("Terlalu pendek.")
            continue
        if p1 != getpass.getpass("Ulangi password: "):
            print("Tidak sama.")
            continue
        return p1


def cmd_init():
    if os.path.exists(CONFIG_PATH):
        print(f"{CONFIG_PATH} sudah ada, dilewati.")
        return
    user = ask("Nama pengguna admin", "admin")
    cfg = {"listen": "0.0.0.0", "port": 8080, "trust_proxy": False, "session_hours": 12,
           "secret": secrets.token_hex(32),
           "users": {user: {"hash": hash_password(ask_password()), "role": "admin", "sv": 0}},
           "devices": []}
    save_config(cfg)
    print("Akun admin dibuat. Tambahkan komputer lewat menu Pengaturan di web.")


def cmd_resetpw(name):
    cfg = load_config()
    rec = cfg["users"].get(name, {"role": "admin", "sv": 0})
    rec["hash"] = hash_password(ask_password())
    rec["sv"] = rec.get("sv", 0) + 1
    cfg["users"][name] = rec
    save_config(cfg)
    print(f"Password '{name}' disimpan (peran: {rec.get('role')}). Semua sesi login akun ini otomatis keluar.")
    print("Jalankan: systemctl restart wol-panel")


def main():
    global CFG
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "init":
        return cmd_init()
    if not os.path.exists(CONFIG_PATH):
        sys.exit("config.json belum ada. Jalankan dulu: python3 wol.py init")
    CFG = load_config()
    if cmd == "users":
        for u, v in sorted(CFG["users"].items()):
            print(f"{u:<24} {v.get('role', 'user')}")
        return
    if cmd == "resetpw":
        if len(sys.argv) < 3:
            sys.exit("Pakai: python3 wol.py resetpw <nama_pengguna>")
        return cmd_resetpw(sys.argv[2])
    if cmd == "list":
        st = all_status()
        for d in CFG["devices"]:
            s = {True: "menyala", False: "mati", None: "-"}[st[d["id"]]]
            print(f"{d['id']:<16} {d['name']:<22} {d['mac']}  {d.get('ip', ''):<15} {s}")
        return
    if cmd == "wake":
        if len(sys.argv) < 3:
            sys.exit("Pakai: python3 wol.py wake <id>")
        dev = next((d for d in CFG["devices"] if d["id"] == sys.argv[2]), None)
        if not dev:
            sys.exit("ID tidak ditemukan. Lihat: python3 wol.py list")
        send_wol(dev)
        write_log("cli", "nyalakan", dev["id"], "localhost")
        print(f"Magic packet dikirim ke {dev['mac']} via {dev.get('broadcast')}.")
        return
    if cmd == "serve":
        addr = (CFG.get("listen", "0.0.0.0"), int(CFG.get("port", 8080)))
        print(f"WOL Panel berjalan di http://{addr[0]}:{addr[1]}")
        load_scans()
        try:  # aturan lama berisi nama akun -> berpola '*'
            generalize_rules([a for sc in SCANS.values() for a in sc.get("apps", [])])
        except Exception as e:
            print("aturan:", e, file=sys.stderr)
        load_vmstate()
        load_metrics()
        load_install()
        threading.Thread(target=install_loop, daemon=True).start()
        threading.Thread(target=term_reaper, daemon=True).start()
        threading.Thread(target=scanner_loop, daemon=True).start()
        threading.Thread(target=monitor_loop, daemon=True).start()
        ThreadingHTTPServer(addr, Handler).serve_forever()
        return
    print(__doc__)


if __name__ == "__main__":
    main()
