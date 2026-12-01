# Escaneo de puertos y vulnerabilidades con nmap, nuclei e informe PDF

Script en Python que audita una lista de 5 direcciones IP (incluido el sistema local) en tres fases:

1. **nmap**: 5 variantes de escaneo para descubrir puertos, servicios, sistema operativo y reglas de cortafuegos.
2. **nuclei**: detección de vulnerabilidades y malas configuraciones conocidas sobre las mismas IP. Es independiente de nmap: no usa sus resultados.
3. **Informe PDF**: se genera a partir del XML y, opcionalmente, incluye un análisis redactado por IA (API de Groq).

> **Uso responsable.** Escanea únicamente equipos propios o para los que tengas autorización expresa. Escanear sistemas ajenos sin permiso puede ser ilegal.

## Requisitos

| Componente | Obligatorio | Para qué |
|---|---|---|
| Python 3.9+ | Sí | Ejecutar el script |
| [nmap](https://nmap.org/download.html) en el `PATH` | Para la fase 1 | Escaneo de puertos |
| [nuclei](https://github.com/projectdiscovery/nuclei) en el `PATH` | Para la fase 2 | Escaneo de vulnerabilidades |
| `reportlab` | Para el PDF | Generar el informe |
| `python-dotenv` | Para el análisis con IA | Leer la clave desde `.env` |

Si falta nmap o nuclei, solo se omite su fase; el resto sigue funcionando. Si falta `reportlab`, solo se omite el PDF.

```bash
pip install reportlab python-dotenv

# nmap
sudo apt install nmap          # Debian/Ubuntu
brew install nmap              # macOS

# nuclei
brew install nuclei            # macOS
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

La primera ejecución de nuclei descarga sus plantillas, por lo que necesita conexión a Internet.

## Configuración

Edita las constantes al principio de `escaneo_nmap_nuclei.py`:

| Constante | Por defecto | Descripción |
|---|---|---|
| `OBJETIVOS` | 5 IP de ejemplo | Lista de IP a escanear. **Cámbialas por las tuyas.** Se valida que sean IP válidas |
| `TIMEOUT_NMAP_POR_IP` | `900` | Segundos máximos por IP en cada escaneo nmap |
| `NUCLEI_SEVERIDADES` | `low,medium,high,critical` | Severidades que se reportan (añade `info` para más detalle) |
| `TIMEOUT_NUCLEI_POR_IP` | `600` | Segundos máximos por IP para nuclei |
| `USAR_IA` | `True` | `False` desactiva el análisis con IA (nada sale de tu equipo) |
| `GROQ_MODELO` | `openai/gpt-oss-120b` | Modelo de Groq |
| `IA_MODO` | `"conjunto"` | `"conjunto"`: una petición con todos los escaneos. `"individual"`: una por escaneo |
| `MAX_CHARS_IA_TOTAL` | `16000` | Texto total enviado a la IA en modo conjunto |
| `MAX_CHARS_IA` | `8000` | Texto máximo por escaneo en modo individual |

### Clave de Groq (opcional)

Crea un archivo `.env` **en la misma carpeta que el script**:

```
GROQ_API_KEY=gsk_tu_clave_aqui
```

- La ruta del `.env` es siempre la del script, así que funciona igual con y sin `sudo`.
- Si existe una variable de entorno `GROQ_API_KEY`, tiene prioridad sobre el `.env`.
- Restringe el acceso (`chmod 600 .env`); el script avisa si el archivo es legible por otros usuarios.
- No subas el `.env` a ningún repositorio: añádelo a tu `.gitignore`.

## Uso

```bash
python3 escaneo_nmap_nuclei.py
sudo python3 escaneo_nmap_nuclei.py     # recomendado en Linux/macOS
```

Regenerar el PDF a partir de un XML existente, sin volver a escanear:

```bash
python3 escaneo_nmap_nuclei.py --informe ruta/al/archivo.xml
```

Esto sobrescribe el PDF con el mismo nombre si ya existe.

### Privilegios

Sin permisos de administrador/root el script sigue funcionando, pero con menos cobertura:

| Escaneo | Con root | Sin root |
|---|---|---|
| 1. TCP, todos los puertos (`-PA -sT -p-`) | Sí | Sí |
| 2. UDP, 15 puertos más usados (`-PU -sU`) | Sí | Se omite |
| 3. TCP 21-31 y UDP 53 | TCP + UDP | Solo TCP |
| 4. Cortafuegos, 100 puertos (`-sA -F`) | Sí | Se omite |
| 5. Servicios, SO y DNS (`-sV -O -R`) | Con detección de SO | Sin `-O` |
| nuclei | Sí | Sí (no necesita privilegios) |

## Qué hace cada fase

### Fase 1: nmap

Cada variante se lanza una sola vez con las 5 IP como objetivo. Los comandos están definidos en la lista `ESCANEOS` del script y se pueden modificar o ampliar.

### Fase 2: nuclei

nuclei analiza directamente las IP de `OBJETIVOS`. Se ejecuta con:

| Opción | Función |
|---|---|
| `-jsonl -silent -nc` | Salida limpia, una línea JSON por hallazgo |
| `-duc` | No comprueba actualizaciones |
| `-ni` | Sin interactsh: no envía peticiones a servidores externos |
| `-timeout 5` | 5 s máximo por petición, para no esperar en puertos que no responden |
| `-stats` | Muestra el progreso periódicamente (aparece también en el log) |
| `-as` | Escaneo automático: detecta la tecnología y solo lanza las plantillas relacionadas |
| `-severity ...` | Filtra por `NUCLEI_SEVERIDADES` |

`-as` se apoya en la detección de tecnologías web, así que funciona mejor con servicios HTTP/HTTPS que con servicios que no son web.

### Fase 3: informe PDF

El PDF contiene:

1. **Resumen general**: tabla de puertos abiertos, tabla de vulnerabilidades con colores por severidad y, si hay IA, un resumen global.
2. **Detalle por escaneo**: comando ejecutado, estado, datos extraídos (hosts, puertos, hallazgos) y análisis de la IA.

Con `IA_MODO = "conjunto"` todos los escaneos se envían en una sola petición. Si Groq rechaza la petición por ser demasiado grande (HTTP 413), la respuesta sale truncada o no sigue el formato esperado, el script pasa automáticamente al modo individual. Tras cada llamada se imprimen los tokens consumidos, para que puedas comparar ambos modos.

Si no hay clave, `USAR_IA = False` o la API falla, el PDF se genera igualmente con los datos técnicos y un aviso en lugar del análisis. Un fallo en el PDF nunca afecta al XML, que ya está guardado.

## Archivos generados

Todo se guarda en `<Escritorio>/nmap/` (el script detecta `Desktop`, `Escritorio` y las variantes de OneDrive):

| Archivo | Contenido |
|---|---|
| `AAAA-MM-DD_HH-MM-SS_escaneo.xml` | Resultados completos de todos los escaneos |
| `AAAA-MM-DD_HH-MM-SS_escaneo.pdf` | Informe legible |
| `logs/AAAA-MM-DD_escaneo.log` | Salida de terminal; un log por día, en modo añadir |

La hora en el nombre evita que una ejecución manual sobrescriba otra. Con `sudo`, los archivos y carpetas quedan a nombre del usuario que lanzó el script, no de root.

### Estructura del XML

```
<monitorizacion objetivos fecha privilegios>
  <escaneo nombre descripcion argumentos objetivos estado>   ← uno por cada comando nmap
    <nmaprun> ... </nmaprun>
  </escaneo>
  <escaneo nombre="6_nuclei_vulnerabilidades" ...>           ← nuclei
    <hallazgo id nombre severidad host ip coincidencia tags>
      <descripcion/> <referencia/> <extraido/>
    </hallazgo>
  </escaneo>
  <resumen_puertos_abiertos>  <puerto ip id servicio version/> ...
  <resumen_vulnerabilidades>  <vulnerabilidad severidad id nombre coincidencia/> ...
</monitorizacion>
```

El atributo `estado` de cada escaneo puede ser `completado`, `omitido`, `timeout` o `error`.

## Privacidad

Si el análisis con IA está activo, se envían a Groq (un tercero) las IP, puertos, servicios y vulnerabilidades detectados. Si no quieres que salgan de tu red, pon `USAR_IA = False`. Los datos del escaneo se marcan como no fiables en el prompt, para que un banner de servicio con texto malicioso no pueda dar órdenes a la IA.

## Solución de problemas

| Problema | Causa y solución |
|---|---|
| `nuclei no está instalado o no está en el PATH` con `sudo` | `sudo` usa otro `PATH` y puede no incluir `~/go/bin`. Usa `sudo -E` o instala nuclei en `/usr/local/bin` |
| `falta python-dotenv` o `falta reportlab` con `sudo` | `sudo` usa el Python del sistema. Instala los paquetes también para él |
| `no existe .../.env` | El `.env` debe estar junto al script. Revisa la ruta que muestra el mensaje |
| `HTTP 413` desde Groq | Petición demasiado grande para el límite del modelo. El script reintenta en modo individual; también puedes bajar `MAX_CHARS_IA_TOTAL` |
| `HTTP 401/403` desde Groq | Clave rechazada. Revisa `GROQ_API_KEY` |
| nmap omite equipos remotos | Si no responden al ping, nmap los da por caídos. Añade `-Pn` a los argumentos de las variantes en `ESCANEOS` |
| Muchas líneas de progreso en el log | Espacia las estadísticas de nuclei añadiendo `-si 15` a los argumentos |

## Ejecución programada

El script no necesita terminal, así que puede lanzarse desde `cron` o el Programador de tareas. Ten en cuenta que esos entornos tienen un `PATH` reducido: usa rutas absolutas para `python3` y asegúrate de que `nmap` y `nuclei` están accesibles desde él.
