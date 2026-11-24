#!/usr/bin/env python3
"""
Monitorización de puertos abiertos (nmap) y vulnerabilidades (nuclei) sobre una
lista de 5 direcciones IP, incluido el sistema local.

Fase 1: 5 variantes de nmap sobre todas las IP de OBJETIVOS.
Fase 2: nuclei sobre las mismas IP. Es independiente de nmap: no usa sus
        resultados y se ejecuta aunque nmap falle o no esté instalado.

Los resultados de todos los escaneos se combinan en un único archivo XML:
    <Escritorio>/nmap/AAAA-MM-DD_escaneo.xml
Lo que saldría por terminal se guarda también en:
    <Escritorio>/nmap/logs/AAAA-MM-DD_escaneo.log

IMPORTANTE: escanea únicamente equipos propios o para los que tengas
autorización expresa. Edita la lista OBJETIVOS con tus IP reales.

Requisitos:
    - nmap instalado y accesible en el PATH (si falta, solo se omite la fase 1)
    - nuclei instalado y accesible en el PATH (si falta, solo se omite la fase 2)
        macOS:  brew install nuclei
        Go:     go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
      La primera ejecución descarga las plantillas (necesita Internet).
    - Python 3.9+
    - Ejecutar como administrador/root para los escaneos UDP y de detección de SO
      (sin privilegios, esos escaneos se omiten o se degradan automáticamente).
      nuclei no necesita privilegios.

Uso:
    python3 escaneo_nmap_nuclei.py
    sudo python3 escaneo_nmap_nuclei.py      # recomendado (Linux/macOS)
"""

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

# Las 5 IP a escanear (la primera es el sistema local). EDÍTALAS.
OBJETIVOS = [
    "127.0.0.1",
    "10.0.2.2",
    "10.0.2.3",
    "10.0.2.4",
    "10.0.2.5"
]

# Los tiempos máximos se multiplican por el número de IP.
TIMEOUT_NMAP_POR_IP = 900  # segundos por IP, para cada escaneo nmap

# --- Configuración de nuclei -------------------------------------------------
NUCLEI_NOMBRE = "6_nuclei_vulnerabilidades"
NUCLEI_SEVERIDADES = "low,medium,high,critical"  # añade "info" para más detalle
TIMEOUT_NUCLEI_POR_IP = 600  # segundos por IP
ORDEN_SEVERIDAD = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Cada variante: nombre, descripción, argumentos de nmap, si requiere root,
# y (opcional) argumentos alternativos si no hay privilegios.
ESCANEOS = [
    {
        "nombre": "1_tcp_ping_ack_todos_los_puertos",
        "descripcion": "Descubrimiento con ping TCP ACK (-PA) y todos los puertos TCP (-p-)",
        "args": ["-PA", "-sT", "-p-", "-v", "-T4"],
        "requiere_root": False,
    },
    {
        "nombre": "2_udp_ping_top_15",
        "descripcion": "Descubrimiento con ping UDP (-PU) y los 15 puertos UDP más usados",
        "args": ["-PU", "-sU", "--top-ports", "15", "-v", "-T4"],
        "requiere_root": True,
        "alternativa": None,  # sin root se omite
    },
    {
        "nombre": "3_puertos_especificos_tcp_udp",
        "descripcion": "Rango TCP 21-31 y UDP 53 (-p T:21-31,U:53)",
        "args": ["-sT", "-sU", "-p", "T:21-31,U:53", "-v", "-T4"],
        "requiere_root": True,
        "alternativa": ["-sT", "-p", "21-31", "-v", "-T4"],  # sin root: solo TCP
    },
    {
        "nombre": "4_cortafuegos_rapido",
        "descripcion": "Escaneo ACK (-sA) para detectar reglas de cortafuegos, 100 puertos (-F)",
        "args": ["-sA", "-F", "-v", "-T4"],
        "requiere_root": True,
        "alternativa": None,  # sin root se omite
    },
    {
        "nombre": "5_protocolos_so_resolucion_dns",
        "descripcion": "Servicios por nombre (-p http,https,...), SO (-O) y resolución DNS (-R)",
        "args": ["-sV", "-O", "-R", "-p", "ftp,ssh,smtp,http,https,mysql", "-v", "-T4"],
        "requiere_root": True,
        "alternativa": ["-sV", "-R", "-p", "ftp,ssh,smtp,http,https,mysql", "-v", "-T4"],  # sin -O
    },
]


def validar_objetivos() -> None:
    """Comprueba que OBJETIVOS son direcciones IP válidas (y no opciones de línea de comandos)."""
    if not OBJETIVOS:
        raise ValueError("La lista OBJETIVOS está vacía")
    for ip in OBJETIVOS:
        ipaddress.ip_address(ip)  # lanza ValueError si no es una IP válida


def es_administrador() -> bool:
    """Devuelve True si el script se ejecuta con privilegios elevados."""
    try:
        return os.geteuid() == 0  # Linux / macOS
    except AttributeError:
        import ctypes  # Windows

        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False


def obtener_home_usuario() -> Path:
    """
    Devuelve el directorio personal del usuario real.
    Con sudo, Path.home() apunta a /root; usamos SUDO_USER para obtener
    el home del usuario que lanzó el script, de modo que la carpeta de
    destino sea la misma con y sin sudo.
    """
    usuario_sudo = os.environ.get("SUDO_USER")
    if usuario_sudo and usuario_sudo != "root":
        try:
            import pwd  # solo Linux / macOS

            return Path(pwd.getpwnam(usuario_sudo).pw_dir)
        except (ImportError, KeyError):
            pass
    return Path.home()


def devolver_propiedad_al_usuario(ruta: Path) -> None:
    """Si se ejecuta con sudo, deja el archivo/carpeta a nombre del usuario real."""
    usuario_sudo = os.environ.get("SUDO_USER")
    if not usuario_sudo or usuario_sudo == "root":
        return
    try:
        import pwd

        info = pwd.getpwnam(usuario_sudo)
        os.chown(ruta, info.pw_uid, info.pw_gid)
    except (ImportError, KeyError, PermissionError, AttributeError):
        pass


def obtener_carpeta_destino() -> Path:
    """Crea (si no existe) y devuelve la carpeta 'nmap' dentro del escritorio."""
    home = obtener_home_usuario()
    candidatos = [
        home / "Desktop",
        home / "Escritorio",
        home / "OneDrive" / "Desktop",
        home / "OneDrive" / "Escritorio",
    ]
    escritorio = next((c for c in candidatos if c.is_dir()), candidatos[0])
    carpeta = escritorio / "nmap"
    existia = carpeta.is_dir()
    carpeta.mkdir(parents=True, exist_ok=True)
    if not existia:
        devolver_propiedad_al_usuario(carpeta)
    return carpeta


# --------------------------------------------------------------------------- #
# nmap
# --------------------------------------------------------------------------- #
def ejecutar_nmap(args: list) -> ET.Element:
    """Ejecuta nmap sobre todas las IP con salida XML por stdout y devuelve <nmaprun>."""
    comando = ["nmap", *args, "-oX", "-", *OBJETIVOS]
    print(f"    $ nmap {' '.join(args)} <{len(OBJETIVOS)} IP>")
    resultado = subprocess.run(
        comando,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_NMAP_POR_IP * len(OBJETIVOS),
    )
    if resultado.returncode != 0 and not resultado.stdout.strip():
        raise RuntimeError(resultado.stderr.strip() or "nmap terminó con error")
    return ET.fromstring(resultado.stdout)


def resumen_puertos_abiertos(nmaprun: ET.Element) -> list:
    """Extrae (ip, puerto/protocolo, servicio, versión) de los puertos abiertos de cada host."""
    abiertos = []
    for host in nmaprun.iterfind("host"):
        ip = "?"
        for direccion in host.iterfind("address"):
            if direccion.get("addrtype") in ("ipv4", "ipv6"):
                ip = direccion.get("addr", "?")
                break
        for puerto in host.iterfind(".//port"):
            estado = puerto.find("state")
            if estado is None or not estado.get("state", "").startswith("open"):
                continue
            servicio = puerto.find("service")
            nombre = servicio.get("name", "?") if servicio is not None else "?"
            version = ""
            if servicio is not None:
                version = " ".join(
                    filter(None, [servicio.get("product"), servicio.get("version")])
                )
            abiertos.append(
                (ip, f"{puerto.get('portid')}/{puerto.get('protocol')}", nombre, version)
            )
    return abiertos


def fase_nmap(raiz: ET.Element, root: bool, total_fases: int) -> dict:
    """Ejecuta las 5 variantes de nmap. Devuelve {(ip, puerto): (servicio, versión)}."""
    puertos_globales = {}

    if shutil.which("nmap") is None:
        print("AVISO: nmap no está instalado o no está en el PATH; se omite la fase 1.")
        print("  Linux (Debian/Ubuntu): sudo apt install nmap")
        print("  macOS:                 brew install nmap")
        print("  Windows:               https://nmap.org/download.html\n")
        ET.SubElement(
            raiz, "escaneo", nombre="nmap", estado="omitido"
        ).text = "nmap no está instalado"
        return puertos_globales

    for i, escaneo in enumerate(ESCANEOS, start=1):
        print(f"[{i}/{total_fases}] {escaneo['descripcion']}")
        args = escaneo["args"]

        if escaneo["requiere_root"] and not root:
            args = escaneo.get("alternativa")
            if args is None:
                print("    -> Omitido (requiere privilegios de administrador)\n")
                ET.SubElement(
                    raiz, "escaneo", nombre=escaneo["nombre"], estado="omitido"
                ).text = "Requiere privilegios de administrador"
                continue
            print("    -> Sin privilegios: usando variante reducida")

        contenedor = ET.SubElement(
            raiz,
            "escaneo",
            nombre=escaneo["nombre"],
            descripcion=escaneo["descripcion"],
            argumentos=" ".join(args),
            objetivos=",".join(OBJETIVOS),
        )
        try:
            nmaprun = ejecutar_nmap(args)
            contenedor.set("estado", "completado")
            contenedor.append(nmaprun)
            for ip, puerto, servicio, version in resumen_puertos_abiertos(nmaprun):
                puertos_globales[(ip, puerto)] = (servicio, version)
            print("    -> Completado\n")
        except subprocess.TimeoutExpired:
            contenedor.set("estado", "timeout")
            print("    -> Tiempo de espera agotado\n")
        except Exception as exc:  # noqa: BLE001
            contenedor.set("estado", "error")
            contenedor.text = str(exc)
            print(f"    -> Error: {exc}\n")

    return puertos_globales


# --------------------------------------------------------------------------- #
# nuclei (independiente de nmap)
# --------------------------------------------------------------------------- #
def ejecutar_nuclei(args: list) -> list:
    """
    Ejecuta nuclei sobre las IP de OBJETIVOS y devuelve los hallazgos
    (una lista de diccionarios, uno por línea JSONL).
    """
    with tempfile.NamedTemporaryFile(
        "w", suffix=".txt", delete=False, encoding="utf-8"
    ) as f:
        f.write("\n".join(OBJETIVOS) + "\n")
        ruta_objetivos = f.name

    hallazgos = []
    lineas_error = []

    def leer_stdout(flujo):
        # Líneas JSON = hallazgos; cualquier otra línea se muestra como progreso.
        for linea in flujo:
            linea = linea.strip()
            if not linea:
                continue
            if linea.startswith("{"):
                try:
                    hallazgos.append(json.loads(linea))
                    continue
                except json.JSONDecodeError:
                    pass
            print(f"    {linea}")

    def leer_stderr(flujo):
        # Aquí llegan las estadísticas de -stats y los mensajes de error.
        for linea in flujo:
            linea = linea.strip()
            if linea:
                lineas_error.append(linea)
                print(f"    {linea}")

    try:
        comando = ["nuclei", "-l", ruta_objetivos, *args]
        print(f"    $ nuclei -l <{len(OBJETIVOS)} IP> {' '.join(args)}")
        proceso = subprocess.Popen(
            comando,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        hilos = [
            threading.Thread(target=leer_stdout, args=(proceso.stdout,), daemon=True),
            threading.Thread(target=leer_stderr, args=(proceso.stderr,), daemon=True),
        ]
        for hilo in hilos:
            hilo.start()
        try:
            proceso.wait(timeout=TIMEOUT_NUCLEI_POR_IP * len(OBJETIVOS))
        except subprocess.TimeoutExpired:
            proceso.kill()
            proceso.wait()
            raise
        finally:
            for hilo in hilos:
                hilo.join(timeout=5)
    finally:
        os.unlink(ruta_objetivos)

    if proceso.returncode != 0 and not hallazgos:
        raise RuntimeError(
            "\n".join(lineas_error[-5:])[-500:] or "nuclei terminó con error"
        )
    return hallazgos


def hallazgo_a_xml(h: dict) -> ET.Element:
    """Convierte un resultado JSON de nuclei en un elemento <hallazgo>."""
    info = h.get("info") or {}
    tags = info.get("tags") or []
    if isinstance(tags, list):
        tags = ",".join(str(t) for t in tags)

    elemento = ET.Element(
        "hallazgo",
        id=str(h.get("template-id", "?")),
        nombre=str(info.get("name", "?")),
        severidad=str(info.get("severity", "unknown")),
        tipo=str(h.get("type", "")),
        host=str(h.get("host", "")),
        ip=str(h.get("ip", "")),
        coincidencia=str(h.get("matched-at", "")),
        tags=str(tags),
    )
    if h.get("matcher-name"):
        elemento.set("matcher", str(h["matcher-name"]))
    if info.get("description"):
        ET.SubElement(elemento, "descripcion").text = str(info["description"]).strip()
    referencias = info.get("reference") or []
    if isinstance(referencias, str):
        referencias = [referencias]
    for ref in referencias:
        ET.SubElement(elemento, "referencia").text = str(ref)
    for extraido in h.get("extracted-results") or []:
        ET.SubElement(elemento, "extraido").text = str(extraido)
    return elemento


def fase_nuclei(raiz: ET.Element, indice: int, total: int) -> list:
    """
    Ejecuta nuclei sobre las mismas IP que nmap y añade el resultado al XML.
    Devuelve los hallazgos como tuplas (severidad, id, nombre, coincidencia).
    """
    print(f"[{indice}/{total}] Escaneo de vulnerabilidades con nuclei "
          f"(severidad: {NUCLEI_SEVERIDADES})")

    if shutil.which("nuclei") is None:
        print("    -> Omitido: nuclei no está instalado o no está en el PATH")
        print("       (con sudo el PATH puede no incluir ~/go/bin; prueba 'sudo -E'")
        print("        o instala nuclei en /usr/local/bin)\n")
        ET.SubElement(
            raiz, "escaneo", nombre=NUCLEI_NOMBRE, estado="omitido"
        ).text = "nuclei no está instalado"
        return []

    print(f"    Objetivos: {', '.join(OBJETIVOS)}")
    # -jsonl: una línea JSON por hallazgo | -silent: solo resultados
    # -nc: sin colores | -duc: no comprobar actualizaciones
    # -ni: sin interactsh (no envía peticiones OAST a servidores externos)
    # -timeout 5: 5 s máximo por petición, para no esperar en puertos que no responden
    # -stats: muestra el progreso periódicamente (así no parece congelado)
    # -as: escaneo automático; detecta la tecnología del puerto y solo lanza
    #      las plantillas relacionadas en vez de todas
    args = [
        "-jsonl", "-silent", "-nc", "-duc", "-ni",
        "-timeout", "5",
        "-stats",
        "-as",
        "-severity", NUCLEI_SEVERIDADES,
    ]

    contenedor = ET.SubElement(
        raiz,
        "escaneo",
        nombre=NUCLEI_NOMBRE,
        descripcion="Detección de vulnerabilidades con nuclei sobre las IP objetivo",
        argumentos=" ".join(args),
        objetivos=",".join(OBJETIVOS),
    )

    encontrados = []
    try:
        hallazgos = ejecutar_nuclei(args)
        contenedor.set("estado", "completado")
        contenedor.set("total_hallazgos", str(len(hallazgos)))
        for h in hallazgos:
            contenedor.append(hallazgo_a_xml(h))
            info = h.get("info") or {}
            encontrados.append(
                (
                    str(info.get("severity", "unknown")),
                    str(h.get("template-id", "?")),
                    str(info.get("name", "?")),
                    str(h.get("matched-at", "")),
                )
            )
        print(f"    -> Completado: {len(hallazgos)} hallazgo(s)\n")
    except subprocess.TimeoutExpired:
        contenedor.set("estado", "timeout")
        print("    -> Tiempo de espera agotado\n")
    except Exception as exc:  # noqa: BLE001
        contenedor.set("estado", "error")
        contenedor.text = str(exc)
        print(f"    -> Error: {exc}\n")

    encontrados.sort(key=lambda t: (ORDEN_SEVERIDAD.get(t[0], 99), t[1], t[3]))
    return encontrados


# --------------------------------------------------------------------------- #
# Registro de salida
# --------------------------------------------------------------------------- #
class Tee:
    """Escribe a la vez en la salida original (terminal) y en el fichero de log."""

    def __init__(self, original, fichero):
        self.original = original
        self.fichero = fichero

    def write(self, texto):
        try:
            self.original.write(texto)
        except Exception:  # p. ej. sin terminal bajo cron
            pass
        self.fichero.write(texto)
        self.fichero.flush()

    def flush(self):
        try:
            self.original.flush()
        except Exception:
            pass
        self.fichero.flush()


@contextmanager
def registrar_salida(carpeta: Path, ahora: datetime):
    """Duplica stdout y stderr en <carpeta>/logs/AAAA-MM-DD_escaneo.log (modo añadir)."""
    carpeta_logs = carpeta / "logs"
    existia = carpeta_logs.is_dir()
    carpeta_logs.mkdir(parents=True, exist_ok=True)
    if not existia:
        devolver_propiedad_al_usuario(carpeta_logs)

    archivo_log = carpeta_logs / f"{ahora:%Y-%m-%d}_escaneo.log"
    es_nuevo = not archivo_log.exists()
    fichero = open(archivo_log, "a", encoding="utf-8")
    if es_nuevo:
        devolver_propiedad_al_usuario(archivo_log)

    stdout_original, stderr_original = sys.stdout, sys.stderr
    sys.stdout = Tee(stdout_original, fichero)
    sys.stderr = Tee(stderr_original, fichero)
    try:
        print("=" * 60)
        print(f"Inicio de la ejecución: {ahora:%Y-%m-%d %H:%M:%S}")
        print(f"Log: {archivo_log}")
        print("=" * 60)
        yield archivo_log
    finally:
        print(f"\nFin de la ejecución: {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        sys.stdout, sys.stderr = stdout_original, stderr_original
        fichero.close()


# --------------------------------------------------------------------------- #
# Orquestación
# --------------------------------------------------------------------------- #
def ejecutar_escaneos(carpeta: Path, ahora: datetime) -> int:
    validar_objetivos()
    print(f"Objetivos ({len(OBJETIVOS)}): {', '.join(OBJETIVOS)}\n")

    root = es_administrador()
    if not root:
        print("AVISO: sin privilegios de administrador; el escaneo UDP se omitirá y")
        print("       el escaneo agresivo se ejecutará sin detección de SO.\n")

    archivo_salida = carpeta / f"{ahora:%Y-%m-%d}_escaneo.xml"

    raiz = ET.Element(
        "monitorizacion",
        objetivos=",".join(OBJETIVOS),
        fecha=ahora.isoformat(timespec="seconds"),
        privilegios="root" if root else "usuario",
    )

    total_fases = len(ESCANEOS) + 1  # +1 por nuclei

    # ---- Fase 1: nmap ----
    puertos_globales = fase_nmap(raiz, root, total_fases)

    # ---- Fase 2: nuclei (independiente: no usa los resultados de nmap) ----
    vulnerabilidades = fase_nuclei(raiz, total_fases, total_fases)

    # ---- Resúmenes consolidados dentro del propio XML ----
    resumen = ET.SubElement(raiz, "resumen_puertos_abiertos")
    for (ip, puerto), (servicio, version) in sorted(puertos_globales.items()):
        ET.SubElement(
            resumen, "puerto", ip=ip, id=puerto, servicio=servicio, version=version
        )

    resumen_vuln = ET.SubElement(
        raiz, "resumen_vulnerabilidades", total=str(len(vulnerabilidades))
    )
    for severidad, plantilla, nombre, coincidencia in vulnerabilidades:
        ET.SubElement(
            resumen_vuln,
            "vulnerabilidad",
            severidad=severidad,
            id=plantilla,
            nombre=nombre,
            coincidencia=coincidencia,
        )

    arbol = ET.ElementTree(raiz)
    ET.indent(arbol, space="  ")  # Python 3.9+
    arbol.write(archivo_salida, encoding="utf-8", xml_declaration=True)
    devolver_propiedad_al_usuario(archivo_salida)

    # ---- Resumen por pantalla ----
    print("=" * 60)
    print(f"Puertos abiertos detectados por nmap: {len(puertos_globales)}")
    for (ip, puerto), (servicio, version) in sorted(puertos_globales.items()):
        print(f"  {ip:<16} {puerto:<12} {servicio:<15} {version}")
    print("-" * 60)
    print(f"Vulnerabilidades detectadas por nuclei: {len(vulnerabilidades)}")
    for severidad, plantilla, nombre, coincidencia in vulnerabilidades:
        print(f"  [{severidad.upper():<8}] {nombre} ({plantilla})")
        print(f"             {coincidencia}")
    print("=" * 60)
    print(f"Resultados guardados en: {archivo_salida}")
    return 0


def main() -> int:
    ahora = datetime.now()
    carpeta = obtener_carpeta_destino()
    with registrar_salida(carpeta, ahora):
        try:
            return ejecutar_escaneos(carpeta, ahora)
        except Exception as exc:  # deja constancia en el log de cualquier fallo
            print(f"ERROR inesperado: {exc!r}")
            return 1


if __name__ == "__main__":
    sys.exit(main())
