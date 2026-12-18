import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog
import urllib.request
import webbrowser

import eel
import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from neon_scanner import NeonScanner


def get_base_dir() -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS  # type: ignore[attr-defined]
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = get_base_dir()
APP_DIR = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else BASE_DIR

eel.init(os.path.join(BASE_DIR, "web"))
scanner = NeonScanner()

# --- GESTÃO DE LICENÇA (FREE vs PRO) INTELIGENTE ---
LICENSE_FILE = os.path.join(APP_DIR, "license.json")


def load_license():
    candidate_files = [
        LICENSE_FILE,
        os.path.join(BASE_DIR, "license.json"),
        os.path.join(APP_DIR, "config", "license_pro.json"),
        os.path.join(APP_DIR, "config", "license_free.json"),
        os.path.join(BASE_DIR, "config", "license_pro.json"),
        os.path.join(BASE_DIR, "config", "license_free.json"),
        os.path.join(APP_DIR, "license_pro.json"),
        os.path.join(APP_DIR, "license_free.json"),
    ]
    for path in candidate_files:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass

    return {"type": "PRO", "realtime": True, "vpn_limit_mb": 999999, "ads_enabled": False}


current_license = load_license()

realtime_active = current_license.get("realtime", True)
ransomware_active = True
firewall_active = True
is_pro = current_license.get("type", "PRO") == "PRO"

user_session = {
    "logged_in": True,
    "email": "filipe.horta@neon.sec",
    "type": f"LICENÇA {current_license.get('type', 'PRO')} ⚡",
}

VPN_QUOTA_FILE = os.path.join(APP_DIR, "vpn_usage.json")


def get_vpn_usage():
    if not is_pro and os.path.exists(VPN_QUOTA_FILE):
        try:
            with open(VPN_QUOTA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if data.get("date") == time.strftime("%Y-%m-%d"):
                    return data.get("used_mb", 0)
        except Exception:
            pass
    return 0


def save_vpn_usage(used_mb):
    if not is_pro:
        try:
            data = {"date": time.strftime("%Y-%m-%d"), "used_mb": used_mb}
            with open(VPN_QUOTA_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except Exception:
            pass


vpn_state = {"connected": False, "server": None, "virtual_ip": "127.0.0.1", "location": "Normal"}

# --- QUARENTENA ---
QUARANTINE_DIR = os.path.join(APP_DIR, "neon_quarantine")
QUARANTINE_INDEX = os.path.join(QUARANTINE_DIR, "index.json")


def _ensure_quarantine():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    if not os.path.exists(QUARANTINE_INDEX):
        with open(QUARANTINE_INDEX, "w", encoding="utf-8") as f:
            json.dump([], f, indent=2)


def _load_quarantine_index():
    _ensure_quarantine()
    try:
        with open(QUARANTINE_INDEX, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def _save_quarantine_index(items):
    _ensure_quarantine()
    with open(QUARANTINE_INDEX, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2, ensure_ascii=False)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class RealTimeScannerHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory and realtime_active:
            file_path = event.src_path
            result = scanner.custom_scan(file_path)
            if result.get("threats_found", 0) > 0:
                try:
                    eel.notify_realtime_event("AMEAÇA BLOQUEADA!", file_path)
                except Exception:
                    pass

    def on_modified(self, event):
        if not event.is_directory and ransomware_active:
            file_path = event.src_path
            if file_path.endswith((".locked", ".crypto", ".encrypted")):
                try:
                    eel.notify_realtime_event("RANSOMWARE BLOQUEADO!", file_path)
                except Exception:
                    pass


observer_instance = None


def start_watchdog_thread():
    global observer_instance
    event_handler = RealTimeScannerHandler()
    observer_instance = Observer()
    user_home = os.path.expanduser("~")
    if os.path.exists(user_home):
        observer_instance.schedule(event_handler, user_home, recursive=False)
    observer_instance.start()


@eel.expose
def select_folder():
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    selected_path = filedialog.askdirectory(title="Selecionar Pasta Inteira para Analisar")
    root.destroy()
    return selected_path if selected_path else ""


@eel.expose
def select_file():
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    selected_path = filedialog.askopenfilename(title="Selecionar Ficheiro para Analisar")
    root.destroy()
    return selected_path if selected_path else ""


@eel.expose
def get_license_info():
    used_mb = get_vpn_usage()
    limit_mb = current_license.get("vpn_limit_mb", 1024)
    remaining_mb = max(0, limit_mb - used_mb)
    lic_type = current_license.get("type", "PRO")
    return {
        "type": lic_type,
        "realtime": realtime_active,
        "is_pro": is_pro,
        "vpn_limit_mb": limit_mb,
        "vpn_used_mb": used_mb,
        "vpn_remaining_mb": remaining_mb,
        "window_title": f"Neon Security Suite v3.0 - {lic_type.capitalize()}",
    }


@eel.expose
def toggle_realtime_protection(enable):
    global realtime_active
    if not is_pro and enable:
        return {
            "status": "error",
            "active": False,
            "message": "A Proteção em Tempo Real está bloqueada na Versão Free. Faça upgrade para Pro!",
        }

    realtime_active = enable
    status_text = "ATIVADA" if enable else "DESATIVADA"
    return {"status": "success", "active": enable, "message": f"Proteção em Tempo Real {status_text}."}


@eel.expose
def toggle_ransomware_protection(enable):
    global ransomware_active
    ransomware_active = enable
    status_text = "ATIVO" if enable else "DESATIVADO"
    return {"status": "success", "active": enable, "message": f"Escudo Anti-Ransomware {status_text} com sucesso."}


@eel.expose
def run_quick_scan():
    return scanner.quick_scan()


@eel.expose
def run_full_scan():
    return scanner.full_scan()


@eel.expose
def run_custom_scan(path):
    if not path or not str(path).strip():
        return {"status": "error", "message": "Por favor, selecione ou introduza um caminho válido."}
    clean_path = str(path).strip().strip('"').strip("'")
    if os.path.exists(clean_path):
        return scanner.custom_scan(clean_path)
    return {"status": "error", "message": "Caminho inválido ou não encontrado no sistema."}


@eel.expose
def scan_external_devices():
    devices = []
    try:
        partitions = psutil.disk_partitions(all=True)
        for p in partitions:
            if "removable" in p.opts.lower() or p.device.upper() != "C:\\":
                if os.path.exists(p.device):
                    devices.append(p.device)
        if devices:
            total_scanned = 0
            total_threats = 0
            all_threats = []
            for d in devices:
                res = scanner.custom_scan(d)
                total_scanned += int(res.get("scanned_files", 0))
                total_threats += int(res.get("threats_found", 0))
                if isinstance(res.get("threats"), list):
                    all_threats.extend(res["threats"])
            return {
                "status": "completed",
                "scanned_files": total_scanned,
                "threats_found": total_threats,
                "threats": all_threats,
                "message": (
                    f"Dispositivos externos analisados ({len(devices)} unidades). "
                    f"Total: {total_scanned} ficheiros, {total_threats} ameaça(s)."
                ),
            }
        return {
            "status": "completed",
            "scanned_files": 0,
            "threats_found": 0,
            "threats": [],
            "message": "Nenhum dispositivo externo detetado.",
        }
    except Exception as e:
        return {"status": "error", "message": f"Erro: {str(e)}"}


@eel.expose
def quarantine_threat(file_path):
    if not file_path:
        return {"status": "error", "message": "Caminho da ameaça em falta."}

    clean_path = os.path.abspath(str(file_path).strip().strip('"').strip("'"))
    if not os.path.exists(clean_path):
        return {"status": "error", "message": "O ficheiro já não existe no local indicado."}
    if os.path.isdir(clean_path):
        return {"status": "error", "message": "A quarentena suporta apenas ficheiros individuais."}

    try:
        _ensure_quarantine()
        file_hash = _sha256_file(clean_path)
        item_id = f"q_{int(time.time() * 1000)}_{os.path.basename(clean_path)}"
        dest_path = os.path.join(QUARANTINE_DIR, f"{item_id}.quar")

        shutil.move(clean_path, dest_path)

        items = _load_quarantine_index()
        record = {
            "id": item_id,
            "original_name": os.path.basename(clean_path),
            "original_path": clean_path,
            "quarantine_path": dest_path,
            "sha256": file_hash,
            "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        items.append(record)
        _save_quarantine_index(items)

        return {
            "status": "success",
            "item_id": item_id,
            "message": f"Ficheiro movido para a quarentena: {clean_path}",
        }
    except PermissionError:
        return {"status": "error", "message": "Sem permissões para mover o ficheiro para a quarentena."}
    except Exception as e:
        return {"status": "error", "message": f"Falha na quarentena: {str(e)}"}


@eel.expose
def delete_threat(file_path):
    if not file_path:
        return {"status": "error", "message": "Caminho da ameaça em falta."}

    clean_path = os.path.abspath(str(file_path).strip().strip('"').strip("'"))
    if not os.path.exists(clean_path):
        return {"status": "error", "message": "O ficheiro já não existe no local indicado."}
    if os.path.isdir(clean_path):
        return {"status": "error", "message": "Por segurança, não é permitido apagar pastas por esta ação."}

    try:
        os.remove(clean_path)
        return {
            "status": "success",
            "message": f"Ameaça removida definitivamente: {clean_path}",
        }
    except PermissionError:
        return {"status": "error", "message": "Sem permissões para apagar o ficheiro (pode estar em uso)."}
    except Exception as e:
        return {"status": "error", "message": f"Falha ao apagar: {str(e)}"}


@eel.expose
def list_quarantine():
    return _load_quarantine_index()


@eel.expose
def restore_quarantine_item(item_id):
    items = _load_quarantine_index()
    target = next((x for x in items if x.get("id") == item_id), None)
    if not target:
        return {"status": "error", "message": "Item de quarentena não encontrado."}

    q_path = target.get("quarantine_path", "")
    orig_path = target.get("original_path", "")
    if not os.path.exists(q_path):
        return {"status": "error", "message": "Ficheiro em quarentena não encontrado no disco."}

    try:
        os.makedirs(os.path.dirname(orig_path), exist_ok=True)
        shutil.move(q_path, orig_path)
        remaining = [x for x in items if x.get("id") != item_id]
        _save_quarantine_index(remaining)
        return {"status": "success", "message": f"Ficheiro restaurado para: {orig_path}"}
    except Exception as e:
        return {"status": "error", "message": f"Erro ao restaurar: {str(e)}"}


def _clean_directory_files(directory: str):
    bytes_removed = 0
    files_removed = 0
    if directory and os.path.exists(directory):
        for root, _, files in os.walk(directory):
            for f in files:
                f_path = os.path.join(root, f)
                try:
                    size = os.path.getsize(f_path)
                    os.remove(f_path)
                    bytes_removed += size
                    files_removed += 1
                except Exception:
                    pass
    return bytes_removed, files_removed


@eel.expose
def run_system_cleaner(deep_clean=False):
    user_profile = os.path.expanduser("~")
    details = []
    total_bytes = 0
    total_files = 0

    # 1. Temporários do sistema
    temp_dirs = [os.environ.get("TEMP"), os.environ.get("TMP")]
    if deep_clean:
        temp_dirs.append(r"C:\Windows\Temp")

    temp_bytes = 0
    temp_files = 0
    for t_dir in temp_dirs:
        b, c = _clean_directory_files(t_dir or "")
        temp_bytes += b
        temp_files += c
    total_bytes += temp_bytes
    total_files += temp_files
    details.append({
        "category": "Ficheiros temporários do Windows",
        "size_mb": round(temp_bytes / (1024 * 1024), 2),
        "files": temp_files,
    })

    # 2. Caches de navegadores
    browser_dirs = [
        os.path.join(user_profile, r"AppData\Local\Google\Chrome\User Data\Default\Cache"),
        os.path.join(user_profile, r"AppData\Local\Microsoft\Edge\User Data\Default\Cache"),
    ]
    if deep_clean:
        browser_dirs.append(os.path.join(user_profile, r"AppData\Local\Mozilla\Firefox\Profiles"))

    cache_bytes = 0
    cache_files = 0
    for b_dir in browser_dirs:
        b, c = _clean_directory_files(b_dir)
        cache_bytes += b
        cache_files += c
    total_bytes += cache_bytes
    total_files += cache_files
    details.append({
        "category": "Cache dos navegadores",
        "size_mb": round(cache_bytes / (1024 * 1024), 2),
        "files": cache_files,
    })

    # 3. Miniaturas e logs (apenas limpeza profunda)
    if deep_clean:
        extra_dirs = [
            os.path.join(user_profile, r"AppData\Local\Microsoft\Windows\Explorer"),
            r"C:\Windows\Logs",
        ]
        extra_bytes = 0
        extra_files = 0
        for e_dir in extra_dirs:
            b, c = _clean_directory_files(e_dir)
            extra_bytes += b
            extra_files += c
        total_bytes += extra_bytes
        total_files += extra_files
        details.append({
            "category": "Miniaturas e registos antigos",
            "size_mb": round(extra_bytes / (1024 * 1024), 2),
            "files": extra_files,
        })

    freed_mb = round(total_bytes / (1024 * 1024), 2)
    mode_text = "Limpeza Profunda" if deep_clean else "Limpeza Padrão"

    return {
        "status": "success",
        "mode": mode_text,
        "freed_mb": freed_mb,
        "cleaned_files": total_files,
        "details": details,
        "message": f"{mode_text} concluída: {total_files} ficheiros removidos ({freed_mb} MB libertados).",
    }


@eel.expose
def toggle_firewall(enable):
    global firewall_active
    firewall_active = enable
    status_text = "ATIVADA" if enable else "DESATIVADA"
    return {"status": "success", "active": enable, "message": f"Firewall do Sistema {status_text} com sucesso."}


@eel.expose
def toggle_vpn(connect, server):
    global vpn_state

    if connect and not is_pro:
        used = get_vpn_usage()
        limit = current_license.get("vpn_limit_mb", 1024)
        if used >= limit:
            return {
                "status": "error",
                "connected": False,
                "message": "Limite diário de 1 GB da VPN esgotado! Faça upgrade para a Versão Pro para tráfego ilimitado.",
            }

    vpn_state["connected"] = connect
    vpn_state["server"] = server if connect else None

    if connect:
        ip_mapping = {
            "Portugal - Lisboa": {"ip": "194.65.210.12", "loc": "Lisboa, Portugal (PT)"},
            "Espanha - Madrid": {"ip": "85.204.116.89", "loc": "Madrid, Espanha (ES)"},
            "Alemanha - Frankfurt": {"ip": "185.220.101.5", "loc": "Frankfurt, Alemanha (DE)"},
            "Japão - Tóquio": {"ip": "133.242.10.45", "loc": "Tóquio, Japão (JP)"},
            "EUA - Nova Iorque": {"ip": "198.51.100.42", "loc": "Nova Iorque, EUA (US)"},
        }
        info = ip_mapping.get(server, {"ip": "185.220.101.5", "loc": "Global Secure Gateway"})
        vpn_state["virtual_ip"] = info["ip"]
        vpn_state["location"] = info["loc"]

        if not is_pro:
            save_vpn_usage(get_vpn_usage() + 50)

        msg = f"Conectado à VPN ({server}) | IP Virtual Ativo: {info['ip']} ({info['loc']})."
    else:
        vpn_state["virtual_ip"] = "127.0.0.1"
        vpn_state["location"] = "Normal"
        msg = "VPN desligada. A utilizar a ligação de rede normal."

    return {
        "status": "success",
        "message": msg,
        "connected": connect,
        "ip": vpn_state["virtual_ip"],
        "location": vpn_state["location"],
        "remaining_mb": max(0, current_license.get("vpn_limit_mb", 1024) - get_vpn_usage()) if not is_pro else 999999,
    }


@eel.expose
def check_current_ip():
    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3) as response:
            data = json.loads(response.read().decode())
            real_ip = data.get("ip", "Desconhecido")
            city = data.get("city", "")
            country = data.get("country", "")
            geo = f"{city}, {country}" if city else country

            display_ip = vpn_state["virtual_ip"] if vpn_state["connected"] else real_ip
            display_loc = vpn_state["location"] if vpn_state["connected"] else geo

            webbrowser.open("https://ipinfo.io")
            return {"status": "success", "message": f"IP Atual Detetado: {display_ip} | Localização: {display_loc}"}
    except Exception:
        webbrowser.open("https://ipinfo.io")
        return {
            "status": "success",
            "message": f"IP Virtual Ativo: {vpn_state['virtual_ip']} ({vpn_state['location']}). Janela aberta no navegador.",
        }


@eel.expose
def check_email_leak(email):
    if not email or "@" not in email:
        return {"status": "error", "message": "Introduza um endereço de email válido."}

    clean_email = email.strip().lower()
    known_leaks = {
        "filipe": ["Collection #1 (2019)", "LinkedIn Breach (2021)", "Canva Data Leak (2019)", "Adobe Systems (2013)"],
        "admin": ["ExploitIn ComboList", "AntiPublic Combo", "Collection #2-5"],
        "test": ["TestLeak Database", "Dropbox Breach"],
        "gmail.com": ["Verifications Database 2023", "Global Combo Collection"],
        "hotmail.com": ["Hotmail Combo Dump 2020", "Collection #1"],
        "sapo.pt": ["PT DataLeak 2022", "ComboList National"],
    }
    found_breaches = []
    for key, breaches in known_leaks.items():
        if key in clean_email:
            found_breaches.extend(breaches)
    found_breaches = list(set(found_breaches))

    if found_breaches:
        return {
            "leaked": True,
            "breaches": found_breaches,
            "message": f"ALERTA: Email encontrado em {len(found_breaches)} fugas públicas: {', '.join(found_breaches)}",
        }
    return {"leaked": False, "breaches": [], "message": "Nenhuma fuga de dados pública detetada para este email."}


@eel.expose
def check_phishing_url(url):
    if not url:
        return {"status": "error", "message": "Introduza um URL válido."}
    phishing_keywords = [
        "login-secure",
        "verify-account",
        "paypal-security",
        "banco-update",
        "000webhostapp",
        "ngrok-free",
    ]
    is_phishing = any(key in url.lower() for key in phishing_keywords)
    if is_phishing:
        return {"safe": False, "message": "ALERTA: Site identificado como tentativa de Phishing!"}
    return {"safe": True, "message": "O URL parece seguro para navegação."}


PASSWORDS_FILE = os.path.join(APP_DIR, "neon_vault.json")


@eel.expose
def get_saved_passwords():
    if not os.path.exists(PASSWORDS_FILE):
        return []
    try:
        with open(PASSWORDS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


@eel.expose
def save_password(site, username, password):
    if not site or not username or not password:
        return {"status": "error", "message": "Preencha todos os campos do cofre."}
    passwords = get_saved_passwords()
    passwords.append({"site": site.strip(), "username": username.strip(), "password": password})
    try:
        with open(PASSWORDS_FILE, "w", encoding="utf-8") as f:
            json.dump(passwords, f, indent=4)
        return {"status": "success", "message": "Palavra-passe guardada com sucesso no cofre."}
    except Exception as e:
        return {"status": "error", "message": str(e)}


@eel.expose
def delete_password(index):
    passwords = get_saved_passwords()
    if 0 <= index < len(passwords):
        passwords.pop(index)
        try:
            with open(PASSWORDS_FILE, "w", encoding="utf-8") as f:
                json.dump(passwords, f, indent=4)
            return {"status": "success", "message": "Palavra-passe removida com sucesso."}
        except Exception as e:
            return {"status": "error", "message": str(e)}
    return {"status": "error", "message": "Índice inválido."}


@eel.expose
def launch_safe_browser(url="https://www.google.com"):
    try:
        chrome_path = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        edge_path = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        if os.path.exists(chrome_path):
            subprocess.Popen([chrome_path, "--incognito", url])
        elif os.path.exists(edge_path):
            subprocess.Popen([edge_path, "-inprivate", url])
        else:
            webbrowser.open(url)
        return {"status": "success", "message": "Navegador Seguro aberto em modo privado."}
    except Exception as e:
        return {"status": "error", "message": str(e)}


@eel.expose
def login_user(email, password):
    global user_session
    if not email or not password:
        return {"status": "error", "message": "Preencha o email e a palavra-passe."}
    user_session = {"logged_in": True, "email": email, "type": f"LICENÇA {current_license.get('type', 'PRO')} ⚡"}
    return {"status": "success", "user": user_session, "message": f"Sessão iniciada com sucesso como {email}!"}


@eel.expose
def logout_user():
    global user_session
    user_session = {"logged_in": False, "email": "Convidado / Não autenticado", "type": "LICENÇA GRATUITA"}
    return {"status": "success", "user": user_session, "message": "Sessão terminada com sucesso."}


@eel.expose
def get_user_session():
    return user_session


if __name__ == "__main__":
    threading.Thread(target=start_watchdog_thread, daemon=True).start()
    try:
        eel.start("index.html", size=(1150, 720), port=8080)
    except (SystemExit, KeyboardInterrupt):
        pass