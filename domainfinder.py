#!/usr/bin/env python3
"""
Domain Finder v2 — Comprobación fiable de disponibilidad de dominios.

Usa tres métodos en cascada (de más a menos fiable):
  1. RDAP  — REST API oficial de los registros de dominios
  2. WHOIS — Consulta directa al servidor WHOIS del TLD
  3. DNS   — Resolución DNS (menos fiable, último recurso)

Uso:
    python domainfinder.py <texto>
    python domainfinder.py ssys
    python domainfinder.py ssys --workers 80 --timeout 10
    python domainfinder.py ssys --dns-only          (modo rápido, menos fiable)
"""

import json
import socket
import sys
import os
import ssl
import urllib.request
import urllib.error
import concurrent.futures
import threading
import time
from datetime import datetime
from collections import defaultdict

# ─── Configuración ───────────────────────────────────────────────────────────

IANA_TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
IANA_RDAP_URL = "https://data.iana.org/rdap/dns.json"
DEFAULT_WORKERS = 80
DEFAULT_TIMEOUT = 10
CACHE_DIR = "cache"
TLD_CACHE = os.path.join(CACHE_DIR, "tlds.txt")
RDAP_CACHE = os.path.join(CACHE_DIR, "rdap_bootstrap.json")
WHOIS_CACHE = os.path.join(CACHE_DIR, "whois_servers.json")
CACHE_MAX_AGE_DAYS = 7

# Patrones que indican que un dominio NO está registrado en WHOIS
WHOIS_AVAIL_PATTERNS = [
    "no match for",
    "no match",
    "not found",
    "no entries found",
    "no data found",
    "domain not found",
    "no information available",
    "not registered",
    "is available",
    "is free",
    "status: free",
    "status: available",
    "no object found",
    "nothing found",
    "no such domain",
    "the queried object does not exist",
    "object does not exist",
    "domain name not known",
    "no matching record",
    "this domain name has not been registered",
    "domini no trobat",        # .cat
    "el dominio no existe",    # algunos .es
    "no se encontro el objeto",
    "no_se_encontro",            # .mx (usa guiones bajos)
    "object_not_found",           # .mx formato alternativo
    "this query returned 0 objects", # whois.iana.org (.arpa)
]

# Patrones que indican que un dominio SÍ está registrado
WHOIS_TAKEN_PATTERNS = [
    "domain name:",
    "registrant:",
    "registrar:",
    "creation date:",
    "created:",
    "registered on:",
    "registration date:",
    "name server:",
    "nserver:",
    "dnssec:",
    "status: active",
    "status: ok",
    "status: clienttransferprohibited",
    "status: servertransferprohibited",
    "registrant contact:",
    "admin contact:",
    "tech contact:",
    "expires:",
    "expiry date:",
    "expiration date:",
    "paid-till:",
    "registry domain id:",
]

# Patrones que indican que el WHOIS devolvió acceso denegado / rate limit
# (la respuesta NO contiene datos del dominio, es NO CONCLUYENTE)
WHOIS_INCONCLUSIVE_PATTERNS = [
    "not authorised",
    "not authorized",
    "access denied",
    "access to whois",
    "exceeded the established limit",
    "rate limit",
    "too many queries",
    "query rate limit",
    "try again later",
    "please try again",
    "quota exceeded",
    "ip address",
    "request access",
    "you have been blocked",
    "temporarily blocked",
    "connection limit",
    "maximum number of queries",
    "query limit reached",
    "your request is being rate limited",
    "server too busy",
    "service temporarily unavailable",
    "terms of use",
    "conditions of use",
    "permission denied",
    "blacklisted",
    "banned",
    "invalid pattern",             # whois.eu devuelve error de sintaxis
    "registration status: invalid", # whois.imena.bg — dominio no válido para TLD
    "tld not supported",           # whois.mynic.my — TLD no soportado
    "erreur",                      # whois.ati.tn — error de sintaxis francés
    "syntax error",                # errores de parseo genéricos
    "not supported",               # TLD/consulta no soportada
    "invalid domain",              # dominio no válido
    "no server is known",          # servidor WHOIS desconocido
    "does not have any data",      # whois.iana.org cuando no hay datos
]

# SSL context permisivo (algunos servidores RDAP tienen certificados problemáticos)
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


# ─── Utilidades ──────────────────────────────────────────────────────────────

def ensure_cache_dir():
    os.makedirs(CACHE_DIR, exist_ok=True)


def cache_is_valid(filepath: str) -> bool:
    if not os.path.exists(filepath):
        return False
    age = datetime.now().timestamp() - os.path.getmtime(filepath)
    return age < CACHE_MAX_AGE_DAYS * 86400


def http_get(url: str, timeout: int = 15, accept: str = None) -> str:
    headers = {"User-Agent": "DomainFinder/2.0"}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        return resp.read().decode("utf-8")


# ─── Obtener lista de TLDs ──────────────────────────────────────────────────

def get_tlds() -> list[str]:
    ensure_cache_dir()
    if cache_is_valid(TLD_CACHE):
        with open(TLD_CACHE, "r", encoding="utf-8") as f:
            tlds = [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
            if tlds:
                return tlds

    print("[*] Descargando lista de TLDs desde IANA...")
    try:
        data = http_get(IANA_TLD_URL)
    except Exception as e:
        print(f"[!] Error descargando TLDs: {e}")
        if os.path.exists(TLD_CACHE):
            with open(TLD_CACHE, "r", encoding="utf-8") as f:
                return [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
        return _fallback_tlds()

    tlds = [l.strip().lower() for l in data.splitlines() if l.strip() and not l.startswith("#")]
    with open(TLD_CACHE, "w", encoding="utf-8") as f:
        f.write("\n".join(tlds))
    return tlds


def _fallback_tlds() -> list[str]:
    return [
        "com", "net", "org", "info", "biz", "io", "co", "me", "dev", "app",
        "es", "cat", "eu", "uk", "de", "fr", "it", "nl", "be", "pt", "br",
        "mx", "ar", "cl", "us", "ca", "au", "nz", "jp", "cn", "kr",
        "in", "ru", "pl", "cz", "se", "no", "fi", "dk", "at", "ch",
        "online", "store", "shop", "site", "tech", "xyz", "top",
        "club", "live", "pro", "space", "ai", "blog",
    ]


# ─── RDAP Bootstrap ─────────────────────────────────────────────────────────

def load_rdap_bootstrap() -> dict[str, str]:
    """Carga el mapa TLD -> URL del servidor RDAP desde IANA bootstrap."""
    ensure_cache_dir()

    if cache_is_valid(RDAP_CACHE):
        with open(RDAP_CACHE, "r", encoding="utf-8") as f:
            return json.load(f)

    print("[*] Descargando RDAP bootstrap desde IANA...")
    try:
        data = http_get(IANA_RDAP_URL)
        bootstrap = json.loads(data)
    except Exception as e:
        print(f"[!] Error descargando RDAP bootstrap: {e}")
        if os.path.exists(RDAP_CACHE):
            with open(RDAP_CACHE, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    # Parsear formato IANA: {"services": [[ [tld1, tld2], [url1, url2] ], ...]}
    rdap_map = {}
    for entry in bootstrap.get("services", []):
        tlds_list, urls = entry
        # Preferir HTTPS
        url = urls[0]
        for u in urls:
            if u.startswith("https://"):
                url = u
                break
        if not url.endswith("/"):
            url += "/"
        for tld in tlds_list:
            rdap_map[tld.lower()] = url

    with open(RDAP_CACHE, "w", encoding="utf-8") as f:
        json.dump(rdap_map, f)

    return rdap_map


# ─── WHOIS Server Discovery ─────────────────────────────────────────────────

_whois_server_cache = {}
_whois_cache_lock = threading.Lock()


def load_whois_cache() -> dict[str, str]:
    global _whois_server_cache
    ensure_cache_dir()
    if os.path.exists(WHOIS_CACHE):
        try:
            with open(WHOIS_CACHE, "r", encoding="utf-8") as f:
                _whois_server_cache = json.load(f)
        except Exception:
            _whois_server_cache = {}
    return _whois_server_cache


def save_whois_cache():
    ensure_cache_dir()
    with _whois_cache_lock:
        with open(WHOIS_CACHE, "w", encoding="utf-8") as f:
            json.dump(_whois_server_cache, f)


def get_whois_server(tld: str, timeout: float) -> str | None:
    """Obtiene el servidor WHOIS para un TLD consultando whois.iana.org."""
    with _whois_cache_lock:
        if tld in _whois_server_cache:
            cached = _whois_server_cache[tld]
            return cached if cached else None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(("whois.iana.org", 43))
        sock.send(f"{tld}\r\n".encode())
        response = b""
        while True:
            data = sock.recv(4096)
            if not data:
                break
            response += data
        sock.close()

        text = response.decode("utf-8", errors="ignore")
        for line in text.splitlines():
            if line.strip().lower().startswith("whois:"):
                server = line.split(":", 1)[1].strip()
                if server:
                    with _whois_cache_lock:
                        _whois_server_cache[tld] = server
                    return server

        # No WHOIS server found for this TLD
        with _whois_cache_lock:
            _whois_server_cache[tld] = ""
        return None

    except Exception:
        return None


# ─── Métodos de comprobación ─────────────────────────────────────────────────

def check_rdap(domain: str, rdap_url: str, timeout: float) -> tuple[str, bool, str] | None:
    """
    Comprueba disponibilidad via RDAP.
    HTTP 200 = registrado, HTTP 404 = disponible.
    Retorna None si no se pudo determinar (fallback necesario).
    """
    url = f"{rdap_url}domain/{domain}"
    try:
        req = urllib.request.Request(url, headers={
            "Accept": "application/rdap+json",
            "User-Agent": "DomainFinder/2.0",
        })
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            if resp.status == 200:
                return (domain, False, "registrado (RDAP)")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return (domain, True, "disponible (RDAP)")
        if e.code == 400:
            # Algunos servidores RDAP devuelven 400 para dominios inexistentes
            return (domain, True, "disponible (RDAP)")
    except Exception:
        pass
    return None  # No se pudo determinar, necesita fallback


def check_whois(domain: str, tld: str, timeout: float) -> tuple[str, bool, str] | None:
    """
    Comprueba disponibilidad via WHOIS directo.
    Retorna None si no se pudo determinar.
    """
    whois_server = get_whois_server(tld, timeout)
    if not whois_server:
        return None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((whois_server, 43))
        # Algunos servidores necesitan formatos especiales
        query = domain
        if whois_server == "whois.verisign-grs.com":
            query = f"={domain}"  # Búsqueda exacta en Verisign
        sock.send(f"{query}\r\n".encode())

        response = b""
        while True:
            data = sock.recv(4096)
            if not data:
                break
            response += data
        sock.close()

        text = response.decode("utf-8", errors="ignore").lower()

        if not text.strip():
            return None  # Respuesta vacía, no concluyente

        # Normalizar espacios/tabs para que patrones como "status: available"
        # coincidan aunque haya espaciado variable (ej: "Status:     available")
        text_norm = ' '.join(text.split())

        # Comprobar patrones de "no encontrado" (disponible)
        for pattern in WHOIS_AVAIL_PATTERNS:
            if pattern in text_norm:
                return (domain, True, f"disponible (WHOIS: {whois_server})")

        # Comprobar si es respuesta de acceso denegado / rate limit / legal
        # → NO concluyente, no contiene datos reales del dominio
        for pattern in WHOIS_INCONCLUSIVE_PATTERNS:
            if pattern in text_norm:
                return None  # Fallback a DNS

        # Comprobar patrones de "registrado"
        for pattern in WHOIS_TAKEN_PATTERNS:
            if pattern in text_norm:
                return (domain, False, f"registrado (WHOIS: {whois_server})")

        # Heurística mejorada: eliminar líneas de comentario/legal (% o #)
        # antes de evaluar, porque muchos servidores WHOIS devuelven enormes
        # disclaimers legales que no contienen datos del dominio
        lines = text.split('\n')
        data_lines = [l for l in lines 
                      if l.strip() and 
                      not l.strip().startswith('%') and 
                      not l.strip().startswith('#')]
        data_text = '\n'.join(data_lines).strip()
        
        # Si después de quitar comentarios queda suficiente texto
        # Y contiene el nombre del dominio, probablemente está registrado
        if len(data_text) > 150 and domain.lower() in data_text:
            return (domain, False, f"registrado (WHOIS: {whois_server})")

        return None  # No concluyente

    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    except Exception:
        return None


def check_dns(domain: str, timeout: float) -> tuple[str, bool, str]:
    """Comprueba via DNS (menos fiable — último recurso)."""
    try:
        socket.setdefaulttimeout(timeout)
        socket.getaddrinfo(domain, None)
        return (domain, False, "registrado (DNS)")
    except socket.gaierror:
        return (domain, True, "posiblemente disponible (solo DNS - no confirmado)")
    except socket.timeout:
        return (domain, True, "timeout (no confirmado)")
    except Exception:
        return (domain, True, "error (no confirmado)")


# ─── Comprobación combinada ─────────────────────────────────────────────────

# Rate limiters per RDAP/WHOIS server (max 3 concurrent per server)
_server_semaphores = defaultdict(lambda: threading.Semaphore(3))
_server_last_call = defaultdict(float)
_rate_lock = threading.Lock()


def rate_limit(server: str, min_interval: float = 0.15):
    """Espera si es necesario para no saturar un servidor."""
    with _rate_lock:
        now = time.time()
        elapsed = now - _server_last_call[server]
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        _server_last_call[server] = time.time()


def check_domain(domain: str, tld: str, rdap_map: dict, timeout: float) -> tuple[str, bool, str]:
    """
    Comprueba un dominio usando la mejor fuente disponible:
    1. RDAP (más fiable, datos del registro oficial)
    2. WHOIS (fiable, consulta directa)
    3. DNS (último recurso, menos fiable)
    """

    # ── 1. Intentar RDAP ──
    rdap_url = rdap_map.get(tld)
    if rdap_url:
        server = rdap_url.split("/")[2]
        with _server_semaphores[server]:
            rate_limit(server, 0.15)
            result = check_rdap(domain, rdap_url, timeout)
            if result:
                return result

    # ── 2. Intentar WHOIS ──
    whois_key = f"whois-{tld}"
    with _server_semaphores[whois_key]:
        rate_limit(whois_key, 0.3)
        result = check_whois(domain, tld, timeout)
        if result:
            return result

    # ── 3. Último recurso: DNS ──
    return check_dns(domain, timeout)


# ─── Programa principal ─────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Busca disponibilidad de dominios en todos los TLDs (RDAP + WHOIS + DNS)."
    )
    parser.add_argument("nombre", help="Texto base para el dominio (ej: ssys)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help=f"Hilos concurrentes (default: {DEFAULT_WORKERS})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"Timeout en segundos por consulta (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--dns-only", action="store_true",
                        help="Usar solo DNS (rápido pero menos fiable)")
    args = parser.parse_args()

    nombre = args.nombre.strip().lower()
    if not nombre:
        print("[!] Debes proporcionar un nombre válido.")
        sys.exit(1)

    # Obtener TLDs
    tlds = get_tlds()
    total = len(tlds)

    # Cargar RDAP bootstrap y WHOIS cache
    if args.dns_only:
        rdap_map = {}
        print(f"[*] Modo solo DNS (rápido pero menos fiable)")
    else:
        rdap_map = load_rdap_bootstrap()
        load_whois_cache()
        rdap_count = sum(1 for tld in tlds if tld in rdap_map)
        print(f"[*] TLDs con soporte RDAP: {rdap_count}/{total}")
        print(f"[*] Resto se comprobará via WHOIS -> DNS")

    print(f"[*] Comprobando '{nombre}' en {total} TLDs con {args.workers} hilos...")
    print(f"[*] Timeout: {args.timeout}s | Métodos: {'DNS' if args.dns_only else 'RDAP -> WHOIS -> DNS'}")
    print()

    dominios = [(f"{nombre}.{tld}", tld) for tld in tlds]

    disponibles = []       # Confirmados disponibles (RDAP/WHOIS)
    no_disponibles = []    # Confirmados registrados (RDAP/WHOIS/DNS)
    prob_disponibles = []  # Solo confirmados por DNS (menos fiable)
    completados = 0
    lock = threading.Lock()

    start_time = time.time()

    def do_check(item):
        domain, tld = item
        if args.dns_only:
            return check_dns(domain, args.timeout)
        else:
            return check_domain(domain, tld, rdap_map, args.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futuros = {executor.submit(do_check, item): item for item in dominios}

        for futuro in concurrent.futures.as_completed(futuros):
            dominio_str, libre, detalle = futuro.result()

            with lock:
                completados += 1
                is_confirmed = "RDAP" in detalle or "WHOIS" in detalle

                if libre and is_confirmed:
                    disponibles.append((dominio_str, detalle))
                    marca = "✅"
                elif libre and not is_confirmed:
                    prob_disponibles.append((dominio_str, detalle))
                    marca = "🟡"
                else:
                    no_disponibles.append((dominio_str, detalle))
                    marca = "❌"

                pct = completados * 100 // total
                elapsed = time.time() - start_time
                rate = completados / elapsed if elapsed > 0 else 0
                eta = int((total - completados) / rate) if rate > 0 else 0
                eta_str = f"{eta//60}m{eta%60:02d}s" if eta >= 60 else f"{eta}s"

                barra = "█" * (pct // 2) + "░" * (50 - pct // 2)
                print(
                    f"\r  [{barra}] {pct:3d}% ({completados}/{total}) "
                    f"ETA:{eta_str:>6s}  {marca} {dominio_str:<35}",
                    end="", flush=True
                )

    elapsed_total = time.time() - start_time
    print(f"\n\n  ⏱  Completado en {elapsed_total:.0f}s")

    # Guardar caché de servidores WHOIS descubiertos
    if not args.dns_only:
        save_whois_cache()

    # Ordenar resultados
    disponibles.sort(key=lambda x: x[0])
    prob_disponibles.sort(key=lambda x: x[0])
    no_disponibles.sort(key=lambda x: x[0])

    # Escribir archivo
    output_file = f"{nombre}.txt"
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(f"{'='*70}\n")
        f.write(f"  RESULTADOS PARA: {nombre}\n")
        f.write(f"  Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  TLDs comprobados: {total}\n")
        f.write(f"  Método: {'DNS' if args.dns_only else 'RDAP -> WHOIS -> DNS'}\n")
        f.write(f"  Duración: {elapsed_total:.0f}s\n")
        f.write(f"{'='*70}\n\n")

        # Disponibles confirmados
        f.write(f"── ✅ DISPONIBLES CONFIRMADOS ({len(disponibles)}) ──────────────────────\n")
        f.write(f"   (Verificado via RDAP o WHOIS — fiable)\n\n")
        if disponibles:
            for d, detalle in disponibles:
                f.write(f"  ✅  {d:<35}  {detalle}\n")
        else:
            f.write("  (ninguno confirmado como disponible)\n")

        # Posiblemente disponibles (solo DNS)
        if prob_disponibles:
            f.write(f"\n── 🟡 POSIBLEMENTE DISPONIBLES ({len(prob_disponibles)}) ────────────────\n")
            f.write(f"   (Solo verificado via DNS — el dominio podría estar registrado\n")
            f.write(f"    pero sin DNS configurado. Verificar manualmente.)\n\n")
            for d, detalle in prob_disponibles:
                f.write(f"  🟡  {d:<35}  {detalle}\n")

        # No disponibles
        f.write(f"\n── ❌ NO DISPONIBLES ({len(no_disponibles)}) ─────────────────────────\n\n")
        if no_disponibles:
            for d, detalle in no_disponibles:
                f.write(f"  ❌  {d:<35}  {detalle}\n")
        else:
            f.write("  (todos parecen disponibles)\n")

        f.write(f"\n{'='*70}\n")
        f.write(f"  RESUMEN:\n")
        f.write(f"    ✅ Disponibles confirmados:     {len(disponibles)}\n")
        f.write(f"    🟡 Posiblemente disponibles:    {len(prob_disponibles)}\n")
        f.write(f"    ❌ No disponibles:               {len(no_disponibles)}\n")
        f.write(f"    📊 Total comprobados:            {total}\n")
        f.write(f"{'='*70}\n")

    # Resumen en consola
    print()
    print(f"  📊 Resultados:")
    print(f"     ✅ Disponibles (confirmado):      {len(disponibles)}")
    print(f"     🟡 Posiblemente disponibles:      {len(prob_disponibles)}")
    print(f"     ❌ No disponibles:                 {len(no_disponibles)}")
    print(f"     📁 Guardado en:                    {os.path.abspath(output_file)}")
    print()

    if disponibles:
        preview = disponibles[:15]
        print(f"  🔎 Primeros disponibles confirmados:")
        for d, detalle in preview:
            print(f"     ✅ {d:<35} {detalle}")
        if len(disponibles) > 15:
            print(f"     ... y {len(disponibles) - 15} más (ver archivo)")
    print()


if __name__ == "__main__":
    main()
