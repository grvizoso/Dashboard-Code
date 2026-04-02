# ===== Standard library =====
import hashlib
import json
import logging
import os
import re
import tempfile
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
#from imghdr import what
from io import BytesIO
from urllib.parse import urlparse

#import bleach
import boto3
import cairosvg
import requests
from dotenv import load_dotenv
from elasticsearch import Elasticsearch
from elasticsearch import exceptions as es_exceptions
from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from PIL import Image, ImageOps
from pillow_heif import register_heif_opener

register_heif_opener()


# Configura el logger
logging.basicConfig(
    level=logging.INFO,  # O DEBUG si prefieres más detalle
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Cargar las variables de entorno desde el archivo .env
load_dotenv()

# Verificar que todas las variables de entorno necesarias están definidas
REQUIRED_ENV_VARS = [
    "FLASK_SECRET_KEY",
    "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "S3_BUCKET",
    "S3_REGION",
    "S3_BASE_URL",
    "ELASTICSEARCH_HOST",
    "SERPER_API_KEY",
    "FLASK_DEBUG"
]

missing = [var for var in REQUIRED_ENV_VARS if not os.getenv(var)]
if missing:
    raise RuntimeError(f"❌ Faltan variables en .env: {', '.join(missing)}")

# Inicializar la aplicación Flask
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True, #dejar en True si se sirve por HTTPS
    SESSION_COOKIE_SAMETIME="Lax",
    MAX_CONTENT_LENGTH=10 * 1024 * 1024 #10MB
)

MAX_ATTEMPTS = 5  # Número máximo de intentos
LOCKOUT_TIME = 3600  # Tiempo de bloqueo en segundos (60 minutos)
SESSION_TIMEOUT = 3600  # Tiempo de sesión en segundos (1 hora)

#Configuración de AWS S3
AWS_ACCESS_KEY = os.getenv("AWS_ACCESS_KEY")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY")
S3_BUCKET = os.getenv("S3_BUCKET")
S3_REGION = os.getenv("S3_REGION")
S3_BASE_URL = os.getenv("S3_BASE_URL")

# Lista de índices disponibles
indices = {
    "Andorra": "emp_ad",
    "Argentina": "emp_ar",
    "Chile": "emp_cl",
    "Colombia": "emp_co",
    "Ecuador": "emp_ec",
    "España": "emp_es",
    "Francia": "emp_fr",
    "Guatemala": "emp_gt",
    "México": "emp_mx",
    "Omán": "emp_om",
    "Panamá": "emp_pa",
    "Portugal": "emp_pt",
    "Perú": "emp_pe",
    "Worldwide": "emp_ww"
}

# Pipeline de Elasticsearch
pipeline_name = "emp_pipeline"

ALLOWED_SEARCH_FILES = {"nombre", "denominacion", "cif", "web", "telefono", "cp", "cnae"}

def build_es_client(username, password):
        return Elasticsearch(
            hosts=os.getenv("ELASTICSEARCH_HOST"),
            basic_auth=(username, password),
            verify_certs=False,
            headers={"Accept": "application/vnd.elasticsearch+json; compatible-with=8"}
        )

@app.before_request
def connect_elasticsearch():
    if 'username' in session and 'es_password' in session:
       g.es = build_es_client(session['username'], session['es_password']) 
    else:
       g.es = None   

#FUNCIÓN DE LOGIN
@app.route('/', methods=['GET', 'POST'])
def login():
    error = None

    # Inicializar intentos y tiempo de bloqueo en la sesión si no existen
    if 'attempts' not in session:
        session['attempts'] = 0
    if 'lockout_time' not in session:
        session['lockout_time'] = 0

    # Verificar si el usuario está bloqueado
    if session['attempts'] >= MAX_ATTEMPTS:
        remaining_time = session['lockout_time'] - time.time()
        if remaining_time > 0:
            error = f"Too many login attempts. Try again in {int(remaining_time)} seconds."
            return render_template('login.html', error=error)
        else:
            session['attempts'] = 0
            session['lockout_time'] = 0

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # Autenticación con Elasticsearch
        es = build_es_client(username, password)

        try:
            if es.ping():
                # Credenciales válidas
                session['username'] = username
                session['es_password'] = password
                session['token'] = str(uuid.uuid4())  # Generar token único
                session['start_time'] = time.time()  # Guardar tiempo de inicio
                session['attempts'] = 0
                return redirect(url_for('dashboard'))
            else:
                session['attempts'] += 1
                if session['attempts'] >= MAX_ATTEMPTS:
                    session['lockout_time'] = time.time() + LOCKOUT_TIME
                    error = f"Too many login attempts. Try again in {LOCKOUT_TIME // 60} minutes."
                else:
                    error = f"Incorrect credentials. {MAX_ATTEMPTS - session['attempts']} attempts remaining."
        except Exception as e:
            error = "Connection error. Please try later."

    return render_template('login.html', error=error)

#FUNCIÓN DE ACTUALIZACIÓN DE LOGIN
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = session.get('token')
        start_time = session.get('start_time')

        if not token or not start_time or time.time() - start_time > SESSION_TIMEOUT:
            session.clear()
            return redirect(url_for('login', expired=1))

        # 🔁 Refrescar tiempo de sesión en cada petición
        session['start_time'] = time.time()

        return f(*args, **kwargs)
    return decorated_function

#FUNCIÓN PARA VALIDACIÓN Y SANITIZACIÓN
def sanitize_input(input_data, allow_none=False):
    if input_data is None:
        return None if allow_none else ""

    if isinstance(input_data, dict):
        cleaned_dict = {}
        for k, v in input_data.items():
            cleaned_value = sanitize_input(v, allow_none=allow_none)

            # 🔒 Si es el campo teléfono, eliminar todos los espacios (internos y extremos)
            if isinstance(cleaned_value, str) and k.lower() == "telefono":
                cleaned_value = cleaned_value.replace(" ", "")

            cleaned_dict[k] = cleaned_value
        return cleaned_dict

    if isinstance(input_data, list):
        return [sanitize_input(v, allow_none=allow_none) for v in input_data]

    if isinstance(input_data, str):
        # Sustituir saltos de línea por espacio
        cleaned = input_data.replace("\r", " ").replace("\n", " ")
        # Colapsar espacios múltiples
        cleaned = re.sub(r"\s+", " ", cleaned)
        # Trim extremos
        cleaned = cleaned.strip()
        return cleaned

    return input_data

#FUNCIÓN PARA AUTENTICARSE EN ELASTIC 
def get_es_instance():
    from flask import g
    if not g.get('es'):
        raise ValueError("No se pudo obtener instancia de Elasticsearch")
    return g.es

#FUNCIÓN PARA OBTENER PAÍS Y CÓDIGO DE SERPER
def serper_country(selected_index: str):
    country_map = {
        "emp_es": ("Spain", "es"),
        "emp_ad": ("Andorra", "ad"),
        "emp_ar": ("Argentina", "ar"),
        "emp_cl": ("Chile", "cl"),
        "emp_co": ("Colombia", "co"),
        "emp_ec": ("Ecuador", "ec"),
        "emp_fr": ("Francia", "fr"),
        "emp_gt": ("Guatemala", "gt"),
        "emp_mx": ("Mexico", "mx"),
        "emp_om": ("Oman", "om"),
        "emp_pa": ("Panama", "pa"),
        "emp_pe": ("Peru", "pe"),
        "emp_pt": ("Portugal", "pt"),
        "emp_ww": ("United States", "us")
    }
    prefix = "_".join((selected_index or "").split("_")[:2])
    return country_map.get(prefix, ("Spain", "es"))

def normalize_web_host(url_or_domain: str) -> str:
    if not url_or_domain:
        return ""
    u = url_or_domain.strip()
    if not re.match(r"^https?://", u, flags=re.I):
        u = "https://" + u
    try:
        p = urlparse(u)
        host = (p.hostname or "").lower()
        if not host:
            return ""
        if not host.startswith("www."):
            host = "www." + host
        return host
    except Exception:
        return ""

def strip_www(host: str) -> str:
    host = (host or "").strip().lower()
    return host[4:] if host.startswith("www.") else host

def google_s2_favicon_url(domain_or_host: str, sz: int) -> str:
    d = strip_www(domain_or_host)
    return f"https://www.google.com/s2/favicons?domain={d}&sz={sz}" if d else ""

def pick_best_google_favicon(domain_or_host: str) -> str:
    """
    Devuelve una URL s2/favicons lo más grande posible que parezca válida.
    (Prueba de mayor a menor y corta en la primera OK)
    """
    d = strip_www(domain_or_host)
    if not d:
        return ""

    for sz in (512, 256, 128, 64, 32):
        url = google_s2_favicon_url(d, sz)
        try:
            r = requests.get(url, timeout=6)
            r.raise_for_status()
            b = r.content or b""
            # Los favicons pueden ser pequeños: no uses 500 bytes aquí
            if len(b) < 150:
                continue

            img = Image.open(BytesIO(b))
            img.load()  # fuerza lectura real
            w, h = img.size
            # con 32px ya suele valer para favicon
            if min(w, h) >= 32:
                return url
        except Exception:
            continue

    # Si nada cumple, al menos devuelve uno “por defecto”
    return google_s2_favicon_url(d, 64)


def is_too_small_image(image_bytes: bytes, min_side: int = 96) -> bool:
    try:
        img = Image.open(BytesIO(image_bytes))
        w, h = img.size
        return min(w, h) < min_side
    except Exception:
        return False

def serper_places_websites(query: str, location: str, gl: str) -> list[str]:
    headers = {'X-API-KEY': os.getenv("SERPER_API_KEY"), 'Content-Type': 'application/json'}
    payload = {"q": query, "location": location, "gl": gl, "hl": "es", "autocorrect": False}
    res = requests.post("https://google.serper.dev/places", headers=headers, json=payload, timeout=10)
    res.raise_for_status()
    places = res.json().get("places", []) or []
    webs = []
    for p in places:
        w = (p.get("website") or "").strip()
        if w:
            webs.append(w)
    return webs

from collections import Counter

def most_frequent_website(websites: list[str]) -> str:
    if not websites:
        return ""
    norm = [normalize_web_host(w) for w in websites]
    norm = [w for w in norm if w]
    if not norm:
        return ""
    return Counter(norm).most_common(1)[0][0]  # host tipo www.dominio.com

def serper_images(query: str, location: str, gl: str) -> list[dict]:
    headers = {'X-API-KEY': os.getenv("SERPER_API_KEY"), 'Content-Type': 'application/json'}
    payload = {"q": query, "location": location, "gl": gl, "hl": "es"}
    res = requests.post("https://google.serper.dev/images", headers=headers, json=payload, timeout=10)
    res.raise_for_status()
    return res.json().get("images", []) or []

def pick_logo_url(brand_query: str, web_host: str, location: str, gl: str) -> str:
    queries = []
    if web_host:
        domain = web_host.replace("www.", "")
        queries.append(f"site:{domain} logo {brand_query}")
    queries.append(f"{brand_query} logo")

    for q in queries:
        imgs = serper_images(q, location=location, gl=gl)
        for it in imgs[:10]:
            u = (it.get("imageUrl") or "").strip()
            if u:
                return u
    return ""

def make_preview_from_url(
    image_url: str,
    base_string: str,
    *,
    min_bytes: int = 500,
    min_side: int = 96
) -> str:
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
        "Referer": image_url,
        "Accept": "image/avif,image/svg+xml,image/*,*/*;q=0.8"
    }
    res = requests.get(image_url, headers=headers, timeout=10)
    res.raise_for_status()
    image_bytes = res.content or b""

    if len(image_bytes) < min_bytes:
        raise ValueError("Imagen demasiado pequeña / inválida")

    content_type = (res.headers.get("Content-Type", "") or "").lower()
    is_svg = image_url.lower().endswith(".svg") or "image/svg+xml" in content_type or _looks_like_svg(image_bytes)
    if is_svg:
        safe_svg = sanitize_ai_svg(image_bytes)
        image_bytes = cairosvg.svg2png(bytestring=safe_svg)

    fmt = _detect_image_format(image_bytes)
    if fmt not in {"PNG", "JPEG", "WEBP", "AVIF"}:
        raise ValueError(f"Formato no soportado: {fmt}")

    if is_too_small_image(image_bytes, min_side=min_side):
        raise ValueError("Imagen demasiado pequeña (posible borrosa)")

    temp_string = f"{base_string}_{uuid.uidd4().hex}"
    temp_path = normalize_image(BytesIO(image_bytes), is_bytesio=True, base_string=base_string, temp_string=temp_string)
    return temp_path

def upload_preview_path_to_s3(temp_path: str, base_string: str) -> str:
    return upload_to_s3(temp_path, base_string)


#FUNCIÓN PARA ACTUALIZAR EL CAMBIO DE ÍNDICE
@app.route('/update-index', methods=['GET', 'POST'])
@login_required
def update_index():
    if request.method == 'POST':
        data = sanitize_input(request.get_json(silent=True) or {}, allow_none=True)
        selected_index = data.get('selected_index')
    else:
        selected_index = sanitize_input(request.args.get("selected_index"))

    if selected_index in indices.values():
        session['selected_index'] = selected_index
        return '', 204
    return 'Índice no válido', 400

#FUNCIÓN PARA PEDIR UN ÍNDICE ANTES DE BUSCAR, INSERTAR O ACTUALIZAR
def require_index(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        selected_index = session.get("selected_index")
        if not selected_index or selected_index not in indices.values():
            flash("Debe seleccionar un índice válido primero.", "error")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

#FUNCIÓN GENERAL DEL DASHBOARD
@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    if request.method == 'POST':
        selected_index = request.form.get('index')
        if selected_index:
            session['selected_index'] = selected_index
            flash(f"Índice cambiado a: {selected_index}", "success")
        # 🟩 Renderizar directamente
        return render_template(
            'layout.html',
            username=session.get('username'),
            indices=indices,
            selected_index=selected_index
        )

    # Renderizar la página de dashboard
    return render_template(
        'layout.html',
        username=session.get('username'),
        indices=indices,
        selected_index=session.get('selected_index')
    )

#FUNCIÓN PARA DEVOLVER UN DOC DE ELASTIC CON UNA BÚSQUEDA MATCH
@app.route('/get', methods=['GET', 'POST'])
@login_required
@require_index
def get_action():
    if request.method == 'POST':
        # Limpiar resultados anteriores
        session.pop('results', None)
        session.pop('error_message', None)

        logger.info("🔍 POST recibido en /get")
        logger.info(f"📥 Formulario recibido: {request.form}")

        # Guardar en sesión los valores enviados en el formulario
        field = sanitize_input(request.form.get('field'))
        query_text = sanitize_input(request.form.get('query'))
        session['field'] = field
        session['query_text'] = query_text

        # Ejecutar búsqueda y guardar resultados en la sesión
        selected_index = sanitize_input(session.get('selected_index'))
        logger.info(f"📂 Índice seleccionado: {selected_index}")
        logger.info(f"🔎 Campo: {field}")
        logger.info(f"🔎 Término de búsqueda: {query_text}")
        query = {
            "size": 10,  # Número de resultados a devolver
            "query": {
                "match": {
                    field: query_text
                }
            }
        }

        logger.info(f"🛠️ Consulta enviada a Elasticsearch: {query}")

        try:
            logger.info(f"🧠 Sesión actual: {dict(session)}")

            es = get_es_instance()
            res = es.search(index=selected_index, body=query)
            logger.info(f"📊 Respuesta Elasticsearch: {res}")
            print(res)

            session['results'] = [
                {
                    "id": hit['_id'],
                    "score": hit['_score'],
                    "details": hit['_source'],
                    "details_json": json.dumps(hit['_source'], ensure_ascii=False, indent=2),
                    "logo": hit['_source'].get('logo') or None,
                    "favicon": hit['_source'].get('favicon') or None,
                }
                for hit in res['hits']['hits']
            ] if res['hits']['total']['value'] > 0 else []

        except Exception as e:
            error_msg = f"Error en la búsqueda: {str(e)}"
            logger.error(f"🔥 ERROR: {error_msg}")
            session['error_message'] = f"Error en la búsqueda: {str(e)}"

    # Si no se envió formulario, cargar valores guardados en la sesión
    field = session.get('field', 'nombre')  # Valor por defecto: "nombre"
    query_text = session.get('query_text', '')
    selected_index = session.get('selected_index', '')
    results = session.get('results', [])
    error_message = session.get('error_message', None)

    return render_template(
        'get.html',
        results=results,
        doc_id=results[0]["id"] if results else '',
        indices=indices,
        selected_index=selected_index,
        username=session.get('username'),
        query_text=query_text,
        field=field,
        error_message=error_message
    )

#FUNCIÓN PARA INDEXAR UN DOC EN ELASTIC
@app.route('/index', methods=['GET', 'POST'])
@login_required
@require_index
def index_action():
    if request.method == 'POST':
        selected_index = session.get('selected_index')

        form_data = sanitize_input(request.form.to_dict())
        logger.info(form_data)

        # Verificar si al menos un campo tiene datos
        if not any(form_data.values()):
            flash("No se puede guardar un registro vacío.", "error")
            return redirect(url_for('index_action'))
        
        # Guardar datos en Elasticsearch
        try:
            es = get_es_instance()
            res = es.index(index=selected_index, document=form_data, pipeline=pipeline_name)
            doc_id = res.get('_id')
            registrar_auditoria("index", selected_index, doc_id, nuevo=form_data)
            flash("Registro insertado correctamente.", "success")
            return redirect(url_for('get_action'))
        except Exception:
            flash(f"Error al insertar el registro.", "error")
            return redirect(url_for('index_action'))

    return render_template(
        'index.html',
        page_mode="index",
        indices=indices,
        selected_index=session.get('selected_index'),
        username=session.get('username'),
    )

# FUNCIÓN PARA COPIAR LOS DATOS DE GET A INDEX
@app.route("/store-index-data", methods=["POST"])
@login_required
def store_index_data():
    session["index_preload_data"] = request.get_json(silent=True) or {}
    return jsonify({"success": True})


#FUNCIÓN PARA SCRAPEAR SERPER
@app.route("/scrap-serper", methods=["POST"])
@login_required
@require_index
def scrap_serper():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    if not url.startswith("http"):
        return jsonify({"success": False, "message": "URL no válida"}), 400

    try:
        headers = {
            'X-API-KEY': os.getenv("SERPER_API_KEY"),
            "Content-Type": "application/json"
        }
        payload = { "url": url }
        res = requests.post("https://scrape.serper.dev", headers=headers, json=payload, timeout=15)
        res.raise_for_status()
        json_data = res.json()
        texto = json_data.get("text", "")
        jsonld = json_data.get("jsonld", {})
        selected_index = session.get("selected_index", "")

        resultado = {}

        # Caso: Axesor
        if "axesor.es" in url:
            if not selected_index.startswith("emp_es"):
                return jsonify({"success": False, "message": "Solo puedes usar URLs de Axesor con un índice español."}), 400

            nombre_match = re.search(r"(?i)^nombre\s+(.*)$", texto, re.MULTILINE)
            cif_match = re.search(r"(?i)^cif\s+([A-Z0-9]+)$", texto, re.MULTILINE)
            cnae_match = re.search(r"(?i)^cnae\s+(\d{4})", texto, re.MULTILINE)

            resultado = {
                "nombre": nombre_match.group(1).strip() if nombre_match else "",
                "cif": cif_match.group(1).strip() if cif_match else "",
                "cnae": cnae_match.group(1).strip() if cnae_match else ""
            }

        # EINFORMA
        elif "einforma.com" in url:
            if not selected_index.startswith("emp_es"):
                return jsonify({"success": False, "message": "Solo puedes usar URLs de einforma con un índice español."}), 400

            address = jsonld.get("address", {}) if isinstance(jsonld.get("address"), dict) else {}

            # Extraer valores desde texto (más fiables)
            telefono_match = re.search(r"(?i)^tel[eé]fono\s+(\d{6,})", texto, re.MULTILINE)
            web_match = re.search(r"(?i)^web\s+(www\.[a-z0-9\.-]+)", texto, re.MULTILINE)
            cp_match = re.search(r"(?i)^c[óo]digo postal\s+(\d{5})", texto, re.MULTILINE)
            cnae_match = re.search(r"CNAE\s*2009\s+(\d{4})", texto, re.IGNORECASE)
            calle_match = re.search(r"(?i)^domicilio social actual\s+(.*?)(\s+Ver Mapa)?$", texto, re.MULTILINE)

            # Obtener el código postal desde regex o jsonld
            raw_cp = cp_match.group(1).strip() if cp_match else address.get("postalCode", "").strip()

            # Normalizar: si tiene 4 dígitos, anteponer un 0
            if raw_cp.isdigit() and len(raw_cp) == 4:
                raw_cp = "0" + raw_cp

            resultado = {
                "nombre": jsonld.get("name", "").strip(),
                "cif": jsonld.get("vatID", "").strip(),
                "telefono": telefono_match.group(1).strip() if telefono_match else "",
                "web": web_match.group(1).strip() if web_match else "",
                "cp": raw_cp,
                "cnae": cnae_match.group(1).strip() if cnae_match else "",
                "calle": calle_match.group(1).strip() if calle_match else address.get("streetAddress", "").strip()
            }
          
        else:
            return jsonify({"success": False, "message": "Solo se admite scraping desde axesor.es o einforma.com por ahora."}), 400

        if not any(resultado.values()):
            return jsonify({"success": False, "message": "No se extrajo ningún campo relevante"}), 404

        return jsonify({"success": True, **resultado})

    except Exception as e:
        return jsonify({"success": False, "message": f"Error al consultar Serper: {str(e)}"}), 500

#FUNCIÓN PARA LIMPIAR FONDO BLANCO EN IMÁGENES
def clean_background_whitish(path, threshold=240):
    """
    Convierte a blanco puro todos los píxeles suficientemente claros (casi blancos),
    manteniendo el canal alfa.
    """
    img = Image.open(path).convert("RGBA")
    pixels = img.load()
    w, h = img.size

    for y in range(h):
        for x in range(w):
            r, g, b, a = pixels[x, y]

            # Solo tocamos píxeles visibles
            if a == 0:
                continue

            # Si es "casi blanco", lo dejamos en blanco puro
            if r >= threshold and g >= threshold and b >= threshold:
                pixels[x, y] = (255, 255, 255, a)

    img.save(path, "PNG")


#FUNCIÓN PARA BUSCAR LA URL EN SERPER
@app.route("/serper-smart-search", methods=["POST"])
@login_required
def serper_smart_search():
    data = request.get_json(silent=True) or {}
    query = data.get("query", "").strip()

    if not query:
        return jsonify({"success": False, "message": "Consulta vacía"}), 400

    headers = {
        'X-API-KEY': os.getenv("SERPER_API_KEY"),
        "Content-Type": "application/json"
    }

    payload = {
        "q": f"{query} site:www.einforma.com/informacion-empresa/ OR site:www.axesor.es/",
        "location": "Spain",
        "gl": "es",
        "hl": "es"
    }

    try:
        res = requests.post("https://google.serper.dev/search", headers=headers, json=payload, timeout=10)
        res.raise_for_status()
        results = res.json().get("organic", [])

        urls = [r.get("link", "") for r in results[:2] if "einforma.com" in r.get("link", "") or "axesor.es" in r.get("link", "")]
        best_url = next((u for u in urls if "einforma.com" in u), None) or next((u for u in urls if "axesor.es" in u), None)

        if not best_url:
            return jsonify({"success": False, "message": "No se encontró einforma ni axesor en los primeros resultados"}), 404

        return jsonify({"success": True, "url": best_url})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error en SERPER: {str(e)}"}), 500


#FUNCIÓN PARA OBTENER LA RUTA DEL PAÍS DE S3
def get_s3_folder():
    selected_index = session.get("selected_index", "emp_es")  # Valor por defecto
    country_code = selected_index.split("_")[-1]  # Extrae el código de país
    return f"images_{country_code}/"

#FUNCIÓN PARA HASHEAR EL NOMBRE DEL LOGO
def generate_sha256_name(base_string):
    if not base_string or not isinstance(base_string, str):
        raise ValueError("El base_string para el hash es inválido.")
    name_hash = hashlib.sha256(base_string.lower().encode()).hexdigest()
    return f"{name_hash}.png"

#FUNCIÓN PARA NORMALIZAR UN LOGO
def normalize_image(image_source, is_bytesio=False, base_string="tempimage_logo", temp_string=None): 
    if not base_string:
        base_string = "tempimage_logo"

    desired_size = 512
    safezone_percentage = 25
    image_area = int(desired_size * (1 - safezone_percentage / 100))

    try:
        image = Image.open(image_source)
        image = image.convert("RGBA")
    except Exception as e:
        logger.error(f"❌ No se pudo abrir o convertir la imagen: {e}")
        raise ValueError("La imagen tiene un formato inválido o está corrupta.")
    original_width, original_height = image.size

    ratio = min(image_area / original_width, image_area / original_height)
    new_size = (int(original_width * ratio), int(original_height * ratio))
    resized_image = image.resize(new_size, Image.Resampling.LANCZOS)

    new_image = Image.new("RGBA", (desired_size, desired_size), (255, 255, 255, 255))
    x_offset = (desired_size - resized_image.width) // 2
    y_offset = (desired_size - resized_image.height) // 2
    new_image.paste(resized_image, (x_offset, y_offset), mask=resized_image)

    # Seguridad al crear nombres temporales
    try:
        hash_name = generate_sha256_name(base_string)
    except Exception as e:
        logger.error(f"❌ Error generando hash del nombre: {str(e)}")
        hash_name = "tempimage"

    # Usar temp_string si viene del cliente, si no usar hash + timestamp
    temp_suffix = temp_string if temp_string else f"{hash_name}_{uuid.uuid4().hex}"

    # 🔒 SANEAR: quitar caracteres problemáticos para nombres de fichero
    # Sustituimos / \ : * ? " < > | por guiones bajos
    temp_suffix = re.sub(r'[\\/:*?"<>|]+', "_", temp_suffix)

    temp_dir = tempfile.gettempdir()
    new_path = os.path.join(temp_dir, temp_suffix + ".png")
    new_image.save(new_path, "PNG")
    return new_path

# FUNCIÓN PARA INVERTIR UNA IMAGEN
@app.route("/invert-image", methods=["POST"])
@login_required
def invert_image():
    image_url = request.form.get("image_url")
    base_string = request.form.get("base_string", "tempimage_logo")

    if not image_url or not image_url.startswith("/tmp/"):
        return jsonify({"error": "Ruta temporal inválida."}), 400

    temp_dir = tempfile.gettempdir()
    filename = os.path.basename(image_url)
    filepath = os.path.join(temp_dir, filename)

    if not os.path.exists(filepath):
        return jsonify({"error": "La imagen temporal no existe."}), 404

    try:
        img = Image.open(filepath)
        img = img.convert("RGBA")
        r, g, b, a = img.split()
        rgb = Image.merge("RGB", (r, g, b))
        inverted_rgb = ImageOps.invert(rgb)
        inverted = Image.merge("RGBA", (*inverted_rgb.split(), a))

        # 🔒 SANEAR base_string para el nombre temporal
        safe_base = re.sub(r'[\\/:*?"<>|]+', "_", base_string)
        new_name = f"{safe_base}_inv_{int(time.time())}.png"
        output_path = os.path.join(temp_dir, new_name)

        inverted.save(output_path, format="PNG")

        return jsonify({
            "success": True,
            "preview_url": f"/tmp/{new_name}",
            "filename": new_name
        })

    except Exception as e:
        logger.error(f"Error al invertir imagen: {e}")
        return jsonify({"error": "No se pudo invertir la imagen."}), 500

# FUNCIÓN PARA LIMPIAR FONDO CASI BLANCO
@app.route("/clean-image", methods=["POST"])
@login_required
def clean_image():
    image_url = request.form.get("image_url")

    if not image_url or not image_url.startswith("/tmp/"):
        return jsonify({"error": "Ruta temporal inválida."}), 400

    temp_dir = tempfile.gettempdir()
    filename = os.path.basename(image_url)
    filepath = os.path.join(temp_dir, filename)

    if not os.path.exists(filepath):
        return jsonify({"error": "La imagen temporal no existe."}), 404

    try:
        # Limpia el fondo casi blanco → blanco puro
        clean_background_whitish(filepath, threshold=240)

        # Devolvemos la misma ruta; en el front le añadimos cache-buster
        return jsonify({
            "success": True,
            "preview_url": f"/tmp/{filename}"
        })
    except Exception as e:
        logger.error(f"Error al limpiar fondo: {e}")
        return jsonify({"error": "No se pudo limpiar el fondo de la imagen."}), 500


#FUNCIÓN PARA SUBIR LA IMAGEN A S3
def upload_to_s3(file_path, base_string):
    logger.info(f"🆙 Subiendo a S3 - file_path: {file_path}, base_string: {base_string}")

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"No se encontró el archivo a subir: {file_path}")

    # ✅ AQUI la regla definitiva:
    # - Logo: aplanar a blanco antes de subir
    # - Favicon: mantener alpha
    if not (base_string or "").endswith("_favicon"):
        file_path = flatten_png_to_white(file_path)

    s3_client = boto3.client(
        "s3",
        aws_access_key_id=AWS_ACCESS_KEY,
        aws_secret_access_key=AWS_SECRET_KEY,
        region_name=S3_REGION
    )

    s3_folder = get_s3_folder()
    final_filename = generate_sha256_name(base_string)
    s3_key = s3_folder + final_filename

    s3_client.upload_file(
        file_path, S3_BUCKET, s3_key,
        ExtraArgs={
            "ContentType": "image/png",
            "ACL": "public-read",
            # opcional pero recomendable para evitar ver versiones cacheadas
            "CacheControl": "no-cache, max-age=0"
        }
    )

    final_url = f"{S3_BASE_URL}{S3_BUCKET}/{s3_key}"
    logger.info(f"✅ Imagen subida a: {final_url}")
    return final_url

# --- Helpers para SVG de Illustrator con DTD/ENTITY prohibidas ---
SVG_ENTITY_MAP = {
    "&ns_extend;": "http://ns.adobe.com/Extensibility/1.0/",
    "&ns_ai;": "http://ns.adobe.com/AdobeIllustrator/10.0/",
    "&ns_graphs;": "http://ns.adobe.com/Graphs/1.0/",
    "&ns_vars;": "http://ns.adobe.com/Variables/1.0/",
    "&ns_imaging;": "http://ns.adobe.com/ImageReplacement/1.0/",
    "&ns_sfw;": "http://ns.adobe.com/SaveForWeb/1.0/",
    "&ns_custom;": "http://ns.adobe.com/GenericCustomNamespace/1.0/",
    "&ns_adobe_xpath;": "http://ns.adobe.com/XPath/1.0/"
}

def _looks_like_svg(b: bytes) -> bool:
    head = b[:4096].lower()
    return b"<svg" in head or b"image/svg+xml" in head

def sanitize_ai_svg(svg_bytes: bytes) -> bytes:
    # Quitar DOCTYPE (con o sin subconjunto interno) y ENTITY
    text = svg_bytes.decode("utf-8", errors="ignore")
    text = re.sub(r'<!DOCTYPE[^>]*\[[\s\S]*?\]>', '', text, flags=re.I)  # DOCTYPE con []
    text = re.sub(r'<!DOCTYPE[^>]*>', '', text, flags=re.I)             # DOCTYPE simple
    text = re.sub(r'<!ENTITY[^>]*>', '', text, flags=re.I)              # ENTITYs sueltas

    # Sustituir referencias &ns_*; por sus URIs
    for ent, uri in SVG_ENTITY_MAP.items():
        text = text.replace(ent, uri)
    return text.encode("utf-8")

def _detect_image_format(image_bytes: bytes):
    try:
        bio = BytesIO(image_bytes)
        img = Image.open(bio)
        fmt = (img.format or "").upper()  # "PNG", "JPEG", "WEBP", ...
        # Opcional: fuerza carga mínima para descartar bytes corruptos
        img.verify()
        return fmt
    except Exception:
        return None

#FUNCIÓN PARA PROCESAR LAS IMÁGENES Y SUBIRLAS
@app.route("/upload-image", methods=["POST"])
@login_required
def upload_image():
    logger.info("🔁 Llamada recibida en /upload-image")

    image_bytes = None
    base_string = request.form.get("base_string") or "tempimage_logo"
    temp_string = request.form.get("temp_string") or f"{base_string}_{int(time.time())}"

    # 1. Obtener la imagen desde archivo o URL
    if "image" in request.files:
        uploaded_file = request.files["image"]
        filename = uploaded_file.filename.lower()
        image_bytes = uploaded_file.read()

        # Si es SVG (por extensión o por contenido), sanear y convertir
        if filename.endswith(".svg") or _looks_like_svg(image_bytes):
            try:
                safe_svg = sanitize_ai_svg(image_bytes)
                image_bytes = cairosvg.svg2png(bytestring=safe_svg)
            except Exception as e:
                logger.error(f"❌ Error convirtiendo SVG local: {e}")
                return jsonify({"error": "No se pudo convertir el archivo SVG subido (SVG con entidades DTD). Exporta como SVG simple o PNG/JPG."}), 400

        # Validar formato final
        fmt = _detect_image_format(image_bytes)
        if fmt not in {"PNG", "JPEG", "WEBP", "AVIF"}:
            return jsonify({"error": "Formato de imagen no soportado. Usa PNG, JPG, AVIF o WEBP."}), 400

    elif "image_url" in request.form:
        try:
            url = request.form["image_url"]
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
                "Referer": url,
                "Accept": "image/avif,image/svg+xml,image/*,*/*;q=0.8"
            }
            res = requests.get(url, headers=headers, timeout=10)
            res.raise_for_status()
            image_bytes = res.content

            if len(image_bytes) < 500:
                return jsonify({"error": "La imagen descargada parece inválida o demasiado pequeña."}), 400

            # Detectar SVG por extensión, contenido o cabecera
            content_type = res.headers.get("Content-Type", "").lower()
            is_svg = url.lower().endswith(".svg") or "image/svg+xml" in content_type or _looks_like_svg(image_bytes)

            if is_svg:
                try:
                    safe_svg = sanitize_ai_svg(image_bytes)
                    image_bytes = cairosvg.svg2png(bytestring=safe_svg)
                except Exception as e:
                    logger.error(f"❌ Error convirtiendo SVG a PNG: {e}")
                    return jsonify({"error": "No se pudo convertir el SVG (entidades no permitidas). Exporta como SVG simple o usa PNG/JPG."}), 400

            # 3. Validar tipo de imagen después de la conversión (si la hubo)
            fmt = _detect_image_format(image_bytes)
            if fmt not in {"PNG", "JPEG", "WEBP", "AVIF"}:
                return jsonify({"error": "Formato de imagen no soportado. Usa PNG, JPG, AVIF o WEBP."}), 400

        except Exception as e:
            logger.error(f"❌ Error descargando la imagen desde URL: {e}")
            return jsonify({"error": f"No se pudo descargar la imagen: {e}"}), 400
    else:
        return jsonify({"error": "No se proporcionó ninguna imagen."}), 400

    if not image_bytes:
        return jsonify({"error": "No se pudieron obtener los datos de la imagen."}), 400

    # 4. Normalizar y guardar como temporal
    try:
        temp_path = normalize_image(BytesIO(image_bytes), is_bytesio=True, base_string=base_string, temp_string=temp_string)
        return jsonify({
            "success": True,
            "preview_url": f"/tmp/{os.path.basename(temp_path)}",
            "filename": os.path.basename(temp_path)
        })
    except Exception as e:
        logger.error(f"❌ Error procesando imagen: {str(e)}")
        return jsonify({"error": "Error al procesar la imagen."}), 500
   
@app.route('/tmp/<filename>')
@login_required
def serve_temp_image(filename):
    temp_dir = tempfile.gettempdir()
    return send_from_directory(temp_dir, filename)

def flatten_png_to_white(src_path: str) -> str:
    img = Image.open(src_path).convert("RGBA")
    bg = Image.new("RGBA", img.size, (255, 255, 255, 255))  # blanco opaco
    bg.paste(img, (0, 0), img)  # usa alpha de img como máscara
    out = bg.convert("RGB")  # elimina alpha (clave)
    temp_dir = tempfile.gettempdir()
    out_path = os.path.join(temp_dir, f"flat_{uuid.uuid4().hex}.png")
    out.save(out_path, "PNG")
    return out_path

# FUNCIÓN PARA SUBIR UNA IMAGEN TEMPORAL YA PROCESADA (vista previa) A S3
@app.route("/upload-from-preview", methods=["POST"])
@login_required
def upload_from_preview():
    image_url = request.form.get("image_url")
    base_string = request.form.get("base_string") or "tempimage_logo"

    logger.info("🔼 Llamada a /upload-from-preview")
    logger.info(f"🖼️ image_url: {image_url}")
    logger.info(f"📛 base_string: {base_string}")

    if not image_url or not image_url.startswith("/tmp/"):
        return jsonify({"error": "Ruta temporal inválida."}), 400

    temp_dir = tempfile.gettempdir()
    filename = os.path.basename(image_url)
    file_path = os.path.join(temp_dir, filename)

    if not os.path.exists(file_path):
        return jsonify({"error": "La imagen temporal no existe en el servidor."}), 404

    try:
        s3_url = upload_to_s3(file_path, base_string)
        return jsonify({"success": True, "s3_url": s3_url})
    except Exception as e:
        logger.error(f"❌ Error en upload_from_preview: {str(e)}")
        return jsonify({"error": f"Error al subir la imagen a S3: {e}"}), 500

#FUNCIÓN PARA AUTOCOMPLETAR DATOS DE MARCA
@app.route("/autocomplete-brand", methods=["POST"])
@login_required
@require_index
def autocomplete_brand():
    data = sanitize_input(request.get_json(), allow_none=True) or {}
    nombre = (data.get("nombre") or "").strip()
    denominacion = (data.get("denominacion") or "").strip()
    cif = (data.get("cif") or "").strip()  # si lo tienes en el form, mejor

    brand_query = denominacion or nombre
    if not brand_query:
        return jsonify({"success": False, "message": "Nombre o denominación requeridos"}), 400

    selected_index = session.get("selected_index", "")
    location, gl = serper_country(selected_index)

    try:
        # 1) WEBSITE más frecuente (Serper Places)
        websites = serper_places_websites(brand_query, location=location, gl=gl)
        web_host = most_frequent_website(websites)  # www.dominio.com

        # 2) LOGO url (Serper Images)
        logo_src = pick_logo_url(brand_query, web_host, location=location, gl=gl)
        if not logo_src:
            return jsonify({"success": False, "message": "No se encontró logo en Serper Images"}), 404

        # base_string estable (mejor con cif)
        base_base = (f"{cif}_{denominacion or nombre}".strip() if cif else brand_query.strip()).lower()
        base_logo = f"{base_base}_logo"
        base_fav = f"{base_base}_favicon"

        # 3) Procesar + subir LOGO
        logo_preview_path = make_preview_from_url(logo_src, base_string=base_logo)
        logo_s3 = upload_preview_path_to_s3(logo_preview_path, base_string=base_logo)

        # 4) FAVICON (Google s2) → si falla → usar logo
        favicon_s3 = ""
        favicon_src = ""

        # si tenemos web_host, sacamos domain para s2
        if web_host:
            favicon_src = pick_best_google_favicon(web_host)

        if favicon_src:
            try:
                # Favicons: bytes y tamaño mínimo MUCHO más bajos
                fav_preview_path = make_preview_from_url(
                    favicon_src,
                    base_string=base_fav,
                    min_bytes=150,
                    min_side=32
                )
                favicon_s3 = upload_preview_path_to_s3(fav_preview_path, base_string=base_fav)
            except Exception as e:
                logger.warning(f"⚠️ No se pudo procesar favicon s2: {e}")
                favicon_s3 = ""

        if not favicon_s3:
            favicon_s3 = logo_s3  # fallback


        return jsonify({
            "success": True,
            "web": web_host,
            "logo": logo_s3,
            "favicon": favicon_s3,
            # opcional para debug:
            "logo_source": logo_src,
            "favicon_source": favicon_src
        })

    except Exception as e:
        logger.error(f"❌ Error en autocomplete_brand: {e}")
        return jsonify({"success": False, "message": str(e)}), 500

#FUNCIÓN QUE COMPRUEBA SI EXISTE UNA MARCA EN EL ÍNDICE GLOBAL
@app.route("/check-denominacion-global", methods=["POST"])
@login_required
def check_denominacion_global():
    data = request.get_json(silent=True) or {}
    denominacion = data.get("denominacion", "").strip()

    if not denominacion:
        return jsonify({"success": False, "message": "Sin denominación"})

    query = {
        "query": {
            "match": {
                "denominacion": denominacion
            }
        },
        "size": 1
    }

    try:
        es = get_es_instance()
        res = es.search(index="emp_ww", body=query)
        if res["hits"]["total"]["value"] == 0:
            return jsonify({"success": False})

        hit = res["hits"]["hits"][0]
        return jsonify({
            "success": True,
            "id": hit["_id"],
            "source": hit["_source"]
        })
    except Exception as e:
        logger.error(f"❌ Error consultando emp_ww por denominación: {e}")
        return jsonify({"success": False, "message": str(e)})


#FUNCIÓN QUE DEVUELVE UN DOC DE ELASTIC A PARTIR DEL ID
@app.route("/get-doc")
@login_required
@require_index
def get_doc():
    index = sanitize_input(request.args.get("index"))
    doc_id = sanitize_input(request.args.get("id"))

    try:
        es = get_es_instance()
        result = es.get(index=index, id=doc_id)
        document = result["_source"]
        document["_version"] = result["_version"]
        document["_seq_no"] = result["_seq_no"]
        document["_primary_term"] = result["_primary_term"]
        return jsonify({"success": True, "document": document})
    except Exception as e:
        logger.error(f"❌ Error al obtener documento: {e}")
        return jsonify({"success": False})

#FUNCIÓN PARA ACTUALIZAR
@app.route('/update', methods=['GET'])
@login_required
@require_index
def update_action():
    selected_index = session.get('selected_index')
    update_doc_id = session.pop('update_doc_id', '')
    update_index = session.pop('update_index', selected_index)  # fallback

    return render_template(
        'update.html',
        page_mode="update",
        indices=indices,
        selected_index=selected_index,
        username=session.get('username'),
        update_doc_id=update_doc_id,
        update_index=update_index
    )

#FUNCIÓN PARA COMPROBAR NOMBRES SIMILARES A LA HORA DE INDEXAR O ACTUALIZAR
@app.route("/check-similar", methods=["POST"])
@login_required
@require_index
def check_similar():
    data = sanitize_input(request.get_json(silent=True) or {})
    field = data.get("field")
    value = data.get("value")
    if not field or not value:
        return jsonify({"success": False, "message": "Faltan datos"}), 400

    try:
        es = get_es_instance()
        index = session.get("selected_index")
        doc_id = data.get("id")
        doc_id = doc_id.strip() if isinstance(doc_id, str) else None

        must = [{"match": {field: value}}]  # o el campo que sea
        must_not = [{"term": {"_id": doc_id}}] if doc_id else []

        query = {
            "query": {
                "bool": {
                    "must": must,
                    "must_not": must_not
                }
            },
            "size": 10
        }
        res = es.search(index=index, body=query)
        logger.info(f"Respuesta de elastic: {res}")
        resultados = [
            {
                "id": hit["_id"],
                "nombre": hit["_source"].get("nombre"),
                "denominacion": hit["_source"].get("denominacion"),
                "cif": hit["_source"].get("cif"),
                "score": round(hit["_score"], 2)
            }
            for hit in res["hits"]["hits"] if hit["_score"] >= 10
        ]
        return jsonify({"success": True, "results": resultados})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)})

#FUNCIÓN PARA COMPROBAR SI UN CIF YA EXISTE
@app.route("/check-cif", methods=["POST"])
@login_required
@require_index
def check_cif():
    data = sanitize_input(request.get_json(silent=True) or {})
    cif = data.get("value")

    if not cif:
        return jsonify({"success": False, "message": "CIF no proporcionado"}), 400

    try:
        es = get_es_instance()
        index = session.get("selected_index")
        doc_id = data.get("id")
        doc_id = doc_id.strip() if isinstance(doc_id, str) else None

        must = [{"match": {"cif": cif}}]  # o el campo que sea
        must_not = [{"term": {"_id": doc_id}}] if doc_id else []

        query = {
            "query": {
                "bool": {
                    "must": must,
                    "must_not": must_not
                }
            },
            "size": 1
        }
        res = es.search(index=index, body=query)
        duplicado = len(res["hits"]["hits"]) > 0
        return jsonify({"success": True, "duplicado": duplicado})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)})

#FUNCIÓN PARA APLICAR EL PIPELINE LOCAL
def aplicar_pipeline_local(document):
    def normalizar_nombre(nombre):
        if not nombre:
            return ""
        reemplazos = {
            'ç': 'c', 'ñ': 'n', ',': '', '-': '', '.': '',
            'á': 'a', 'ä': 'a', 'à': 'a', 'â': 'a',
            'é': 'e', 'ë': 'e', 'è': 'e', 'ê': 'e',
            'í': 'i', 'ï': 'i', 'ì': 'i', 'î': 'i',
            'ó': 'o', 'ö': 'o', 'ò': 'o', 'ô': 'o',
            'ú': 'u', 'ü': 'u', 'ù': 'u', 'û': 'u',
        }
        resultado = nombre.lower()
        for original, nuevo in reemplazos.items():
            resultado = resultado.replace(original, nuevo)
        return resultado

    def extraer_weblimpia(web):
        if not web or '.' not in web:
            return ""
        partes = web.split('.')
        return partes[1].replace('-', ' ') if len(partes) > 2 else ""

    doc = document.copy()
    nombre = doc.get("nombre")
    web = doc.get("web")

    doc["nombrelimpio"] = normalizar_nombre(nombre)
    doc["weblimpia"] = extraer_weblimpia(web)

    # Simular eliminación de campos con solo una palabra
    if "denominacion" in doc and doc["denominacion"]:
        if len(doc["denominacion"].strip().split()) == 1:
            doc.pop("denominacion.sinespacios", None)

    if "nombrelimpio" in doc and doc["nombrelimpio"]:
        if len(doc["nombrelimpio"].strip().split()) == 1:
            doc.pop("nombrelimpio.sinespacios", None)

    return doc

#FUNCIÓN QUE ACTUALIZA UN DOCUMENTO EN ELASTICSEARCH
@app.route('/update-doc', methods=['POST'])
@login_required
def update_doc():
    data = sanitize_input(request.get_json(silent=True) or {})
    index = data.get["index"]
    doc_id = data.get("id")

    doc_raw = data.get("doc", {})
    sanitized_doc = sanitize_input(doc_raw)  # 🧼 aplica strip + limpieza a todos los campos
    new_data = aplicar_pipeline_local(sanitized_doc)

    version = data.get("version")

    try:
        es = get_es_instance()
        old_doc = es.get(index=index, id=doc_id)["_source"]
        res = es.update(
            index=index,
            id=doc_id,
            doc=new_data,
            if_seq_no=int(data.get("seq_no")),
            if_primary_term=int(data.get("primary_term"))
        )
        logger.info(f"✅ Documento actualizado: {res}")
        registrar_auditoria("update", index, doc_id, nuevo=new_data, anterior=old_doc)
        return jsonify({"success": True})
    except es_exceptions.ConflictError:
        logger.warning("❌ Conflicto de versión detectado al actualizar.")
        return jsonify({"success": False, "message": "⚠️ El documento ha sido modificado por otro usuario. Recarga para continuar.", "conflict": True})
    except Exception as e:
        logger.error(f"❌ Error al actualizar documento: {e}")
        return jsonify({"success": False})

#FUNCIÓN QUE ALMACENA EL ID PARA UPDATE
@app.route("/store-update-id", methods=["POST"])
@login_required
def store_update_id():
    data = sanitize_input(request.get_json(silent=True) or {})
    doc_id = data.get("doc_id")
    index = session.get("selected_index")

    if doc_id and index:
        session["update_doc_id"] = doc_id
        session["update_index"] = index
        return '', 204
    return "Missing doc_id or index", 400

#FUNCIÓN PARA ELIMINAR UN DOCUMENTO
@app.route('/delete', methods=['GET', 'POST'])
@login_required
@require_index
def delete_document():
    if request.method == 'GET':
        return render_template(
            'delete.html',
            username=session.get('username'),
            indices=indices,
            selected_index=session.get('selected_index'),
        )

    data = request.get_json(silent=True) or {}
    index = data.get("index")
    doc_id = data.get("id")

    es = get_es_instance()

    if not index or not doc_id:
        return jsonify({"success": False, "message": "Índice o ID no proporcionado"}), 400

    try:
        # Aquí ya se capturarán errores de permisos
        if not es.exists(index=index, id=doc_id):
            return jsonify({"success": False, "message": "El documento no existe en el índice"}), 404

        old_doc = es.get(index=index, id=doc_id)["_source"]

        res = es.delete(index=index, id=doc_id)
        if res["result"] == "deleted":
            registrar_auditoria("delete", index, doc_id, anterior=old_doc)
            return jsonify({"success": True, "message": "Documento borrado correctamente"})
        else:
            return jsonify({"success": False, "message": "No se pudo eliminar el documento"}), 500

    except es_exceptions.AuthorizationException:
        return jsonify({"success": False, "message": "No tienes permisos para borrar este documento."}), 403
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

#FUNCIÓN PARA VER LOS CAMBIOS DE UN DOCUMENTO
@app.route("/changes", methods=["GET"])
@login_required
def changes_view():
    return render_template("changes.html", username=session.get("username"), indices=indices, selected_index=session.get("selected_index"))

#FUNCIÓN PARA CONSULTAR CAMBIOS EN ELASTICSEARCH
@app.route("/changes-query", methods=["POST"])
@login_required
def changes_query():
    data = sanitize_input(request.get_json(silent=True) or {})
    must = []

    if data.get("indice"):
        must.append({"match": {"indice_afectado": data["indice"]}})
    if data.get("usuario"):
        must.append({"match": {"usuario": data["usuario"]}})
    if data.get("tipo_operacion"):
        must.append({"match": {"tipo_operacion": data["tipo_operacion"]}})
    if data.get("desde") or data.get("hasta"):
        range_filter = {}
        if data.get("desde"):
            range_filter["gte"] = data["desde"]
        if data.get("hasta"):
            range_filter["lte"] = data["hasta"]
        must.append({"range": {"timestamp": range_filter}})

    query = {
        "query": {
            "bool": {
                "must": must
            }
        },
        "size": 1000,
        "sort": [{"timestamp": "desc"}]
    }

    es = get_es_instance()
    try:
        res = es.search(index="emp_changes", body=query)
        hits = [hit["_source"] for hit in res["hits"]["hits"]]

        # 🔎 Filtros manuales si se proporcionan (post-filtrado en Python)
        nombre = data.get("nombre", "").lower()
        denominacion = data.get("denominacion", "").lower()

        if nombre:
            hits = [
                h for h in hits if (
                    nombre in (h.get("contenido_anterior") or {}).get("nombre", "").lower() or
                    nombre in (h.get("contenido_nuevo") or {}).get("nombre", "").lower()
                )
            ]

        if denominacion:
            hits = [
                h for h in hits if (
                    denominacion in (h.get("contenido_anterior") or {}).get("denominacion", "").lower() or
                    denominacion in (h.get("contenido_nuevo") or {}).get("denominacion", "").lower()
                )
            ]


        return jsonify({"success": True, "results": hits})
    except es_exceptions.AuthorizationException:
        return jsonify({"success": False, "error": "No tienes permisos para consultar el historial de cambios."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

#FUNCIÓN PARA REVERTIR UN CAMBIO EN EL ÍNDICE
@app.route("/revert-change", methods=["POST"])
@login_required
def revert_change():
    data = sanitize_input(request.get_json(silent=True) or {})
    doc_id = data.get("documento_id")
    index = data.get("indice_afectado")
    tipo = data.get("tipo_operacion")
    anterior = data.get("contenido_anterior")
    nuevo = data.get("contenido_nuevo")

    es = get_es_instance()

    try:
        if tipo == "delete":
            # Revertir un borrado → reindexar el documento anterior
            if anterior:
                es.index(index=index, id=doc_id, document=anterior, pipeline=pipeline_name)
                registrar_auditoria("revert_delete", index, doc_id, nuevo=anterior)
                return jsonify({"success": True, "message": "Se reinsertó el documento eliminado."})

        elif tipo == "index":
            # Revertir una inserción → eliminar el documento
            if es.exists(index=index, id=doc_id):
                doc_anterior = es.get(index=index, id=doc_id)["_source"]
                es.delete(index=index, id=doc_id)
                registrar_auditoria("revert_index", index, doc_id, anterior=doc_anterior)
                return jsonify({"success": True, "message": "Se eliminó el documento insertado."})

        elif tipo == "update":
            # Revertir una actualización → actualizar al contenido anterior
            if anterior:
                anterior_procesado = aplicar_pipeline_local(anterior)
                es.update(index=index, id=doc_id, body={"doc": anterior_procesado})
                registrar_auditoria("revert_update", index, doc_id, nuevo=anterior_procesado)
                return jsonify({"success": True, "message": "Se restauró el contenido anterior con procesamiento local."})


        return jsonify({"success": False, "message": "No se pudo revertir la operación."})
    except Exception as e:
        logger.error(f"❌ Error al revertir: {e}")
        return jsonify({"success": False, "message": str(e)})


#FUNCIÓN PARA REGISTRAR CAMBIOS DE ÍNDICE
def registrar_auditoria(tipo_operacion, indice, doc_id, nuevo=None, anterior=None):
    es = get_es_instance()
    username = session.get('username')

    log = {
        "usuario": username,
        "timestamp": datetime.now(timezone.utc),
        "tipo_operacion": tipo_operacion,
        "indice_afectado": indice,
        "documento_id": doc_id,
        "contenido_anterior": anterior,
        "contenido_nuevo": nuevo
    }

    es.index(index="emp_changes", document=log)


#FUNCIÓN PARA BUSCAR IMÁGENES EN GOOGLE
@app.route("/search-images", methods=["POST"])
@login_required
@require_index
def search_images():
    data = request.get_json(silent=True) or {}
    query = data.get("query", "")

    selected_index = session.get("selected_index", "")
    location, gl = serper_country(selected_index)

    url = "https://google.serper.dev/images"
    payload = {
        "q": query,
        "location": location,
        "gl": gl,
        "hl": "es"
    }
    headers = {
        'X-API-KEY': os.getenv("SERPER_API_KEY"), 
        'Content-Type': 'application/json'
    }

    try:
        res = requests.post(url, headers=headers, json=payload, timeout=10)
        res.raise_for_status()
        data = res.json()
        return jsonify({"success": True, "images": data.get("images", [])})
    except Exception as e:
        logger.error(f"❌ Error en búsqueda de imágenes: {e}")
        return jsonify({"success": False, "error": str(e)}), 500

#FUNCIÓN PARA SUGERIR GCID A PARTIR DE UNA MARCA O NOMBRE
@app.route("/suggest-gcid", methods=["POST"])
@login_required
@require_index
def suggest_gcid():
    data = request.get_json(silent=True) or {}
    nombre = data.get("nombre", "").strip()
    denominacion = data.get("denominacion", "").strip()
    consulta = denominacion or nombre

    selected_index = session.get("selected_index", "")
    location, gl = serper_country(selected_index)

    if not consulta:
        return jsonify({"success": False, "message": "Nombre o denominación requeridos"}), 400

    headers = {
        'X-API-KEY': os.getenv("SERPER_API_KEY"),
        'Content-Type': 'application/json'
    }
    payload = {
        "q": consulta,
        "location": location,
        "gl": gl,
        "autocorrect": False
    }

    try:
        res = requests.post("https://google.serper.dev/places", headers=headers, json=payload, timeout=10)
        res.raise_for_status()
        lugares = res.json().get("places", [])

        if not lugares:
            return jsonify({"success": False, "message": "Sin resultados"}), 404

        from collections import Counter
        categorias = [
            l.get("category") for l in lugares
            if l.get("category") and l.get("category").strip().lower() != "corporate office"
        ]
        if not categorias:
            return jsonify({"success": False, "message": "Sin categorías útiles"}), 404

        conteo = Counter(categorias).most_common()

        return jsonify({
            "success": True,
            "categorias": [{"categoria": cat, "frecuencia": freq} for cat, freq in conteo]
        })
        
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


#FUNCIÓN PARA VER ESTADÍSTICAS DE LOS ÍNDICES
@app.route("/stats", methods=["GET"])
@login_required
def stats_view():
    return render_template("stats.html", username=session.get("username"), indices=indices, selected_index=session.get("selected_index"))

@app.route("/stats-query", methods=["POST"])
@login_required
def stats_query():
    es = get_es_instance()
    try:
        data = request.get_json(silent=True) or {}
    except:
        data = {}

    selected_indices = data.get("indices")  # lista de índices seleccionados

    results = []

    try:
        cat_indices = es.cat.indices(format="json")
        index_status = {item["index"]: item["status"] for item in cat_indices}

        for country, index in indices.items():
            if index not in index_status or index_status[index] != "open":
                continue
            if selected_indices and index not in selected_indices:
                continue

            try:
                stats = es.indices.stats(index=index)
                size = stats["_all"]["primaries"]["store"]["size_in_bytes"]
                total = stats["_all"]["primaries"]["docs"]["count"] or 1  # evitar división por cero

                denom = es.count(index=index, body={"query": {"exists": {"field": "denominacion"}}})["count"]
                logo = es.count(index=index, body={"query": {"exists": {"field": "logo"}}})["count"]

                results.append({
                    "pais": country,
                    "indice": index,
                    "documentos": total,
                    "con_denom": denom,
                    "porc_denom": round((denom / total) * 100, 1),
                    "con_logo": logo,
                    "porc_logo": round((logo / total) * 100, 1),
                    "tamano_mb": round(size / 1024 / 1024, 2)
                })
            except Exception as e:
                logger.error(f"⚠️ Error al consultar el índice {index}: {e}")
                continue

        return jsonify({"success": True, "results": results})
    except Exception as e:
        return jsonify({"success": False, "error": f"Error general: {str(e)}"})

#LOGOUT
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true", host='0.0.0.0', port=8080)