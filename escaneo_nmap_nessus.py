#!/usr/bin/env python3
"""
Monitorización de puertos abiertos en localhost (127.0.0.1) con 5 variantes de nmap.

Los resultados de todos los escaneos se combinan en un único archivo XML:
    <Escritorio>/nmap/AAAA-MM-DD_escaneo.xml
Lo que saldría por terminal se guarda también en:
    <Escritorio>/nmap/logs/AAAA-MM-DD_escaneo.log

Además lanza un escaneo de vulnerabilidades con Nessus (API REST) y añade su
informe (.nessus, formato XML) al mismo archivo. La configuración se lee de un
fichero .env situado en el mismo directorio que este script (ver .env.example).

Requisitos:
    - nmap instalado y accesible en el PATH
    - Python 3.7+
    - Ejecutar como administrador/root para los escaneos UDP y de detección de SO
      (sin privilegios, esos escaneos se omiten o se degradan automáticamente).

Uso:
    python3 escaneo_nmap.py
    sudo python3 escaneo_nmap.py      # recomendado (Linux/macOS)
"""

import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

OBJETIVO = "127.0.0.1"
TIMEOUT_ESCANEO = 900  # segundos máximos por escaneo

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


def ejecutar_nmap(args: list) -> ET.Element:
    """Ejecuta nmap con salida XML por stdout y devuelve el elemento <nmaprun>."""
    comando = ["nmap", *args, "-oX", "-", OBJETIVO]
    print(f"    $ {' '.join(comando[:-3])} {OBJETIVO}")
    resultado = subprocess.run(
        comando, capture_output=True, text=True, timeout=TIMEOUT_ESCANEO
    )
    if resultado.returncode != 0 and not resultado.stdout.strip():
        raise RuntimeError(resultado.stderr.strip() or "nmap terminó con error")
    return ET.fromstring(resultado.stdout)


def resumen_puertos_abiertos(nmaprun: ET.Element) -> list:
    """Extrae una lista de (puerto/protocolo, servicio, versión) de los puertos abiertos."""
    abiertos = []
    for puerto in nmaprun.iterfind(".//port"):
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
            (f"{puerto.get('portid')}/{puerto.get('protocol')}", nombre, version)
        )
    return abiertos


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


# ----------------------------------------------------------------------------
# Nessus
# ----------------------------------------------------------------------------
RUTA_ENV = Path(__file__).resolve().parent / ".env"
INTERVALO_SONDEO = 30  # segundos entre consultas de estado
SEVERIDADES = {0: "info", 1: "baja", 2: "media", 3: "alta", 4: "critica"}


def cargar_env(ruta: Path) -> dict:
    """Lee un fichero .env sencillo (CLAVE=valor). Las variables de entorno reales
    se usan como respaldo si una clave no está en el fichero."""
    valores = {}
    if ruta.is_file():
        for linea in ruta.read_text(encoding="utf-8").splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#") or "=" not in linea:
                continue
            clave, valor = linea.split("=", 1)
            clave = clave.strip().removeprefix("export ").strip()
            valor = valor.strip()
            if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "\"'":
                valor = valor[1:-1]
            else:
                valor = valor.split(" #", 1)[0].strip()  # comentario al final de línea
            valores[clave] = valor
    return valores


class ClienteNessus:
    """Cliente mínimo de la API REST de Nessus (solo biblioteca estándar)."""

    def __init__(self, url: str, clave_acceso: str, clave_secreta: str, verificar_ssl: bool):
        self.url = url.rstrip("/")
        self.cabeceras = {
            "X-ApiKeys": f"accessKey={clave_acceso}; secretKey={clave_secreta}",
            "Accept": "application/json",
            "User-Agent": "escaneo_nmap/1.0",
        }
        # Nessus usa por defecto un certificado autofirmado
        self.contexto = None if verificar_ssl else ssl._create_unverified_context()

    def _peticion(self, metodo: str, ruta: str, datos=None, crudo: bool = False):
        cuerpo = json.dumps(datos).encode() if datos is not None else None
        ultimo_error = None
        # Solo se reintentan las lecturas (GET): repetir un POST podría crear escaneos duplicados
        max_intentos = 3 if metodo == "GET" else 1
        for intento in range(1, max_intentos + 1):
            cabeceras = dict(self.cabeceras)
            if cuerpo is not None:
                cabeceras["Content-Type"] = "application/json"
            req = urllib.request.Request(
                self.url + ruta, data=cuerpo, headers=cabeceras, method=metodo
            )
            try:
                with urllib.request.urlopen(req, context=self.contexto, timeout=120) as resp:
                    contenido = resp.read()
                break
            except urllib.error.HTTPError as exc:
                detalle = exc.read().decode(errors="replace")[:300]
                raise RuntimeError(f"HTTP {exc.code} en {metodo} {ruta}: {detalle}") from None
            except (ConnectionError, ssl.SSLError, urllib.error.URLError) as exc:
                ultimo_error = exc
                if intento < max_intentos:
                    time.sleep(5 * intento)
        else:
            raise RuntimeError(
                f"No se pudo comunicar con Nessus en {self.url} tras {max_intentos} intento(s) "
                f"({metodo} {ruta}): {ultimo_error}. Revisa: 1) que NESSUS_URL use el "
                f"esquema correcto (Nessus solo atiende por https, normalmente en el puerto 8834); "
                f"2) que el servicio nessusd esté activo y haya terminado de arrancar/compilar "
                f"plugins; 3) que ningún proxy, cortafuegos o VPN corte la conexión."
            ) from None
        if crudo:
            return contenido
        return json.loads(contenido) if contenido.strip() else {}

    def uuid_plantilla(self, nombre: str) -> str:
        plantillas = self._peticion("GET", "/editor/scan/templates").get("templates", [])
        for p in plantillas:
            if nombre.lower() in (p.get("name", "").lower(), p.get("title", "").lower()):
                return p["uuid"]
        disponibles = ", ".join(sorted(p.get("name", "?") for p in plantillas))
        raise RuntimeError(f"Plantilla '{nombre}' no encontrada. Disponibles: {disponibles}")

    def crear_escaneo(self, uuid: str, nombre: str, objetivo: str) -> int:
        cuerpo = {
            "uuid": uuid,
            "settings": {"name": nombre, "text_targets": objetivo, "enabled": True},
        }
        return self._peticion("POST", "/scans", cuerpo)["scan"]["id"]

    def lanzar(self, id_escaneo: int) -> None:
        self._peticion("POST", f"/scans/{id_escaneo}/launch", {})

    def detener(self, id_escaneo: int) -> None:
        try:
            self._peticion("POST", f"/scans/{id_escaneo}/stop", {})
        except RuntimeError:
            pass

    def estado(self, id_escaneo: int) -> str:
        return self._peticion("GET", f"/scans/{id_escaneo}").get("info", {}).get("status", "?")

    def exportar_nessus(self, id_escaneo: int) -> bytes:
        ficha = self._peticion("POST", f"/scans/{id_escaneo}/export", {"format": "nessus"})
        archivo = ficha["file"]
        for _ in range(120):
            if self._peticion("GET", f"/scans/{id_escaneo}/export/{archivo}/status").get("status") == "ready":
                return self._peticion(
                    "GET", f"/scans/{id_escaneo}/export/{archivo}/download", crudo=True
                )
            time.sleep(5)
        raise RuntimeError("La exportación del informe de Nessus no terminó a tiempo")


def resumir_nessus(informe: ET.Element) -> dict:
    """Cuenta los hallazgos por severidad en un informe .nessus."""
    cuentas = {nombre: 0 for nombre in SEVERIDADES.values()}
    for item in informe.iterfind(".//ReportItem"):
        try:
            cuentas[SEVERIDADES[int(item.get("severity", "0"))]] += 1
        except (ValueError, KeyError):
            pass
    return cuentas


def ejecutar_nessus(raiz: ET.Element) -> None:
    """Lanza el escaneo en Nessus y añade el informe al XML raíz."""
    contenedor = ET.SubElement(raiz, "escaneo_nessus")
    print("[Nessus] Escaneo de vulnerabilidades")

    env = cargar_env(RUTA_ENV)
    cfg = lambda clave, defecto="": env.get(clave) or os.environ.get(clave) or defecto  # noqa: E731

    objetivo = cfg("NESSUS_TARGET_IP")
    clave_acceso = cfg("NESSUS_ACCESS_KEY")
    clave_secreta = cfg("NESSUS_SECRET_KEY")
    faltan = [
        n for n, v in (
            ("NESSUS_TARGET_IP", objetivo),
            ("NESSUS_ACCESS_KEY", clave_acceso),
            ("NESSUS_SECRET_KEY", clave_secreta),
        ) if not v
    ]
    if faltan:
        msg = f"Omitido: faltan variables en {RUTA_ENV}: {', '.join(faltan)}"
        print(f"    -> {msg}\n")
        contenedor.set("estado", "omitido")
        contenedor.text = msg
        return

    url = cfg("NESSUS_URL", "https://localhost:8834")
    plantilla = cfg("NESSUS_TEMPLATE", "basic")
    verificar = cfg("NESSUS_VERIFY_SSL", "false").lower() in ("1", "true", "si", "sí", "yes")
    try:
        limite_min = int(cfg("NESSUS_TIMEOUT_MIN", "120"))
    except ValueError:
        limite_min = 120

    contenedor.set("objetivo", objetivo)
    contenedor.set("servidor", url)
    contenedor.set("plantilla", plantilla)

    print(f"    Servidor: {url} (verificar TLS: {verificar})")
    cliente = ClienteNessus(url, clave_acceso, clave_secreta, verificar)
    id_escaneo = None
    try:
        uuid = cliente.uuid_plantilla(plantilla)
        nombre = f"Monitorizacion {datetime.now():%Y-%m-%d %H:%M}"
        id_escaneo = cliente.crear_escaneo(uuid, nombre, objetivo)
        contenedor.set("scan_id", str(id_escaneo))
        cliente.lanzar(id_escaneo)
        print(f"    Escaneo {id_escaneo} lanzado sobre {objetivo} (plantilla '{plantilla}')")

        inicio, ultimo = time.time(), None
        while True:
            estado = cliente.estado(id_escaneo)
            if estado != ultimo:
                print(f"    Estado: {estado}")
                ultimo = estado
            if estado == "completed":
                break
            if estado in ("canceled", "aborted", "stopped"):
                raise RuntimeError(f"El escaneo terminó con estado '{estado}'")
            if time.time() - inicio > limite_min * 60:
                cliente.detener(id_escaneo)
                contenedor.set("estado", "timeout")
                print(f"    -> Tiempo de espera agotado ({limite_min} min); escaneo detenido\n")
                return
            time.sleep(INTERVALO_SONDEO)

        informe = ET.fromstring(cliente.exportar_nessus(id_escaneo))
        contenedor.set("estado", "completado")
        contenedor.append(informe)

        cuentas = resumir_nessus(informe)
        resumen = ET.SubElement(contenedor, "resumen_nessus")
        for nombre_sev, n in cuentas.items():
            resumen.set(nombre_sev, str(n))
        print("    Vulnerabilidades: " + ", ".join(f"{k}={v}" for k, v in cuentas.items()))
        print("    -> Completado\n")
    except Exception as exc:  # noqa: BLE001
        contenedor.set("estado", "error")
        contenedor.text = str(exc)
        print(f"    -> Error: {exc}\n")


def ejecutar_escaneos(carpeta: Path, ahora: datetime) -> int:
    if shutil.which("nmap") is None:
        print("ERROR: nmap no está instalado o no está en el PATH.")
        print("  Linux (Debian/Ubuntu): sudo apt install nmap")
        print("  macOS:                 brew install nmap")
        print("  Windows:               https://nmap.org/download.html")
        return 1

    root = es_administrador()
    if not root:
        print("AVISO: sin privilegios de administrador; el escaneo UDP se omitirá y")
        print("       el escaneo agresivo se ejecutará sin detección de SO.\n")

    archivo_salida = carpeta / f"{ahora:%Y-%m-%d}_escaneo.xml"

    raiz = ET.Element(
        "monitorizacion",
        objetivo=OBJETIVO,
        fecha=ahora.isoformat(timespec="seconds"),
        privilegios="root" if root else "usuario",
    )

    puertos_globales = {}

    for i, escaneo in enumerate(ESCANEOS, start=1):
        print(f"[{i}/{len(ESCANEOS)}] {escaneo['descripcion']}")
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
        )
        try:
            nmaprun = ejecutar_nmap(args)
            contenedor.set("estado", "completado")
            contenedor.append(nmaprun)
            for puerto, servicio, version in resumen_puertos_abiertos(nmaprun):
                puertos_globales[puerto] = (servicio, version)
            print("    -> Completado\n")
        except subprocess.TimeoutExpired:
            contenedor.set("estado", "timeout")
            print("    -> Tiempo de espera agotado\n")
        except Exception as exc:  # noqa: BLE001
            contenedor.set("estado", "error")
            contenedor.text = str(exc)
            print(f"    -> Error: {exc}\n")

    ejecutar_nessus(raiz)

    # Resumen consolidado dentro del propio XML
    resumen = ET.SubElement(raiz, "resumen_puertos_abiertos")
    for puerto, (servicio, version) in sorted(puertos_globales.items()):
        ET.SubElement(
            resumen, "puerto", id=puerto, servicio=servicio, version=version
        )

    arbol = ET.ElementTree(raiz)
    ET.indent(arbol, space="  ")  # Python 3.9+
    arbol.write(archivo_salida, encoding="utf-8", xml_declaration=True)
    devolver_propiedad_al_usuario(archivo_salida)

    print("=" * 60)
    print(f"Puertos abiertos detectados en {OBJETIVO}: {len(puertos_globales)}")
    for puerto, (servicio, version) in sorted(puertos_globales.items()):
        print(f"  {puerto:<12} {servicio:<15} {version}")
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
