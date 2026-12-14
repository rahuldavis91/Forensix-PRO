"""
Forensix PRO v8 - image & PDF forensic analysis (single-file Flask app)

Local run:   pip install -r requirements.txt && python app.py          -> http://127.0.0.1:5000
Production:  gunicorn -w 2 --threads 4 --timeout 120 -b 0.0.0.0:8000 app:app   (behind an HTTPS reverse proxy)
Docker:      docker build -t forensix . && docker run -p 8000:8000 -v forensix_data:/data -e FORENSIX_HTTPS=1 forensix

Environment variables (all optional):
  FORENSIX_SECRET     session signing key (auto-generated and saved in the data folder if not set)
  FORENSIX_DATA       data folder (default ./forensix_data)
  FORENSIX_HTTPS=1    set when served over HTTPS: secure cookies + HSTS
  TRUST_PROXY=1       set when behind nginx/Caddy/a load balancer (uses X-Forwarded-For correctly)
  RETENTION_HOURS     how long reports are kept (default 24)
  HOST, PORT          for `python app.py`

Admin command:  python app.py reset-password <username>

Privacy: uploaded originals are never saved. Heatmaps + report are deleted after RETENTION_HOURS.
No AI training on uploads. Face identification is intentionally NOT implemented.
"""
import os, re, sys, json, math, time, uuid, struct, shutil, hashlib, secrets, sqlite3, threading, base64, logging
from io import BytesIO
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from functools import wraps
from flask import (Flask, request, render_template_string, redirect, session, send_file, g, jsonify, abort,
                   send_from_directory, flash)
from jinja2 import DictLoader
from markupsafe import Markup, escape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from PIL import Image, ExifTags, ImageChops, ImageFilter, ImageOps, ImageDraw
from PIL.ExifTags import IFD, GPS
import numpy as np

try:
    import cv2
    HAS_CV2 = True
except Exception:
    HAS_CV2 = False
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage
    from reportlab.lib.units import inch
    HAS_PDF = True
except Exception:
    HAS_PDF = False

# ------------------------------------------------------------------ config
VERSION = "8.0"
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get('FORENSIX_DATA', os.path.join(BASE, 'forensix_data'))
SCANS = os.path.join(DATA, 'scans'); os.makedirs(SCANS, exist_ok=True)
DB_PATH = os.path.join(DATA, 'forensix.db')
RETENTION_H = float(os.environ.get('RETENTION_HOURS', 24))
HTTPS = os.environ.get('FORENSIX_HTTPS') == '1'
MAX_MB, MAX_MP = 20, 25
Image.MAX_IMAGE_PIXELS = MAX_MP * 1_000_000
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('forensix')

def _secret():
    if os.environ.get('FORENSIX_SECRET'): return os.environ['FORENSIX_SECRET']
    p = os.path.join(DATA, 'secret.key')
    if not os.path.exists(p):
        with open(p, 'w') as f: f.write(secrets.token_hex(32))
        try: os.chmod(p, 0o600)
        except Exception: pass
    return open(p).read().strip()

app = Flask(__name__)
app.secret_key = _secret()
app.config.update(MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  SESSION_COOKIE_SECURE=HTTPS, PERMANENT_SESSION_LIFETIME=timedelta(days=7))
if os.environ.get('TRUST_PROXY') == '1': app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ------------------------------------------------------------------ database
def connect():
    c = sqlite3.connect(DB_PATH, timeout=20); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA busy_timeout=20000"); return c

def get_db():
    if 'db' not in g: g.db = connect()
    return g.db

@app.teardown_appcontext
def _close(e):
    d = g.pop('db', None)
    if d: d.close()

def init_db():
    db = connect()
    db.executescript('''
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL COLLATE NOCASE, email TEXT UNIQUE NOT NULL COLLATE NOCASE,
        password_hash TEXT NOT NULL, api_key_hash TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, user_id INTEGER, filename TEXT, verdict TEXT, score INTEGER, report TEXT, created_at REAL, expires_at REAL);
    CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, ts TEXT, actor TEXT, action TEXT, detail TEXT, prev TEXT, hash TEXT);
    CREATE INDEX IF NOT EXISTS idx_audit_scan ON audit(scan_id);''')
    db.commit(); db.close()

def purge_scans(db, ids):
    for sid in ids:
        shutil.rmtree(os.path.join(SCANS, sid), ignore_errors=True)
        db.execute("DELETE FROM audit WHERE scan_id=?", (sid,)); db.execute("DELETE FROM scans WHERE id=?", (sid,))
    db.commit()

def cleanup_loop():
    while True:
        try:
            db = connect(); purge_scans(db, [r[0] for r in db.execute("SELECT id FROM scans WHERE expires_at<?", (time.time(),)).fetchall()])
            known = {r[0] for r in db.execute("SELECT id FROM scans").fetchall()}; db.close()
            for d in os.listdir(SCANS):
                p = os.path.join(SCANS, d)
                if d not in known and os.path.isdir(p) and time.time() - os.path.getmtime(p) > 3600: shutil.rmtree(p, ignore_errors=True)
        except Exception:
            log.exception("cleanup failed")
        time.sleep(600)

def audit(scan_id, action, detail=""):
    db = get_db(); last = db.execute("SELECT hash FROM audit WHERE scan_id=? ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
    prev = last['hash'] if last else '0' * 64; ts = datetime.utcnow().isoformat(timespec='seconds') + 'Z'
    actor = g.user['username'] if g.get('user') else 'guest'
    h = hashlib.sha256(f"{prev}|{scan_id}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()
    db.execute("INSERT INTO audit(scan_id,ts,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?,?)", (scan_id, ts, actor, action, detail, prev, h)); db.commit()

def verify_chain(scan_id):
    rows = get_db().execute("SELECT * FROM audit WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall(); prev, ok = '0' * 64, True
    for r in rows:
        if r['prev'] != prev or r['hash'] != hashlib.sha256(f"{prev}|{scan_id}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest(): ok = False
        prev = r['hash']
    return rows, ok

# ------------------------------------------------------------------ security & auth helpers
_hits = defaultdict(deque); _hits_lock = threading.Lock()
def rate_ok(key, limit, window=3600):
    with _hits_lock:
        q = _hits[key]; now = time.time()
        while q and now - q[0] > window: q.popleft()
        if len(q) >= limit: return False
        q.append(now); return True

def csrf_token():
    if 'csrf' not in session: session['csrf'] = secrets.token_hex(16)
    return session['csrf']

def wants_json(): return request.path.startswith(('/ui/', '/api/'))

def safe_next(url):
    return url if url and url.startswith('/') and not url.startswith('//') and '\\' not in url else '/'

def login_required(fn):
    @wraps(fn)
    def w(*a, **k):
        if not g.user:
            flash("Please log in to continue.", "info"); return redirect('/login?next=' + request.path)
        return fn(*a, **k)
    return w

def start_session(user_id):
    guest = list(session.get('mine', [])); session.clear(); session['user_id'] = user_id; session.permanent = True
    if guest:  # attach this browser's guest scans to the account
        db = get_db()
        for s in guest: db.execute("UPDATE scans SET user_id=? WHERE id=? AND user_id IS NULL", (user_id, s))
        db.commit()

@app.before_request
def _before():
    g.nonce = secrets.token_urlsafe(12); g.user = None
    if 'user_id' in session:
        g.user = get_db().execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
        if g.user is None: session.pop('user_id', None)
    if request.method == 'POST' and not request.path.startswith('/api/'):
        tok = request.form.get('csrf') or request.headers.get('X-CSRF-Token')
        if not tok or tok != session.get('csrf'): abort(400, "Your session expired. Please refresh the page and try again.")

@app.after_request
def _headers(r):
    r.headers['X-Content-Type-Options'] = 'nosniff'; r.headers['X-Frame-Options'] = 'DENY'; r.headers['Referrer-Policy'] = 'no-referrer'
    r.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'; r.headers['Cache-Control'] = 'no-store'
    r.headers['Content-Security-Policy'] = (f"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{g.get('nonce', '')}'; "
                                           "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    if HTTPS: r.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return r

@app.context_processor
def _ctx():
    return dict(user=g.get('user'), csrf=Markup(f'<input type="hidden" name="csrf" value="{csrf_token()}">'), csrf_val=csrf_token(), nonce=g.get('nonce', ''), retention=RETENTION_H, version=VERSION)

# ------------------------------------------------------------------ forensic helpers
EDIT_SW = ['photoshop', 'gimp', 'lightroom', 'snapseed', 'pixlr', 'canva', 'affinity', 'paint.net', 'facetune', 'picsart', 'adobe', 'luminar',
           'capture one', 'photoscape', 'fotor', 'remini', 'meitu', 'vsco', 'polarr', 'corel']
AI_STR = [b'stable diffusion', b'midjourney', b'dall-e', b'dall\xc2\xb7e', b'openai', b'firefly', b'comfyui', b'automatic1111', b'novelai', b'leonardo.ai',
          b'invokeai', b'negative prompt', b'cfg scale', b'sampler', b'sd-metadata', b'trainedalgorithmicmedia', b'compositewithtrainedalgorithmicmedia',
          b'ai generated', b'ai-generated', b'made with google ai', b'synthid', b'imagen', b'flux.1', b'ideogram', b'bing image creator']
STD_LUM = np.array([16,11,10,16,24,40,51,61,12,12,14,19,26,58,60,55,14,13,16,24,40,57,69,56,14,17,22,29,51,87,80,62,
                    18,22,37,56,68,109,103,77,24,35,55,64,81,104,113,92,49,64,78,87,103,121,120,101,72,92,95,98,112,100,103,99], np.float32)
RELI = dict(integrity='High', metadata='Medium', ela='Medium', noise='Medium', jpeg='Low', copymove='Medium', faces='Low', stego='Medium', ai='Low', pdf='Medium', phash='-')
EXT = {'jpeg': ('jpg', 'jpeg', 'jpe'), 'png': ('png',), 'webp': ('webp',), 'gif': ('gif',), 'bmp': ('bmp',), 'tiff': ('tif', 'tiff'), 'pdf': ('pdf',)}
ORIENT = {2: Image.FLIP_LEFT_RIGHT, 3: Image.ROTATE_180, 4: Image.FLIP_TOP_BOTTOM, 5: Image.TRANSPOSE, 6: Image.ROTATE_270, 7: Image.TRANSVERSE, 8: Image.ROTATE_90}

def M(id, title, kind, risk, weight, summary, details=None, images=None):
    st = 'na' if risk is None else 'bad' if risk >= 60 else 'warn' if risk >= 30 else 'ok'
    if kind == 'info' and risk is None: st = 'info'
    return dict(id=id, title=title, kind=kind, risk=None if risk is None else round(float(risk)), weight=weight, status=st, summary=summary,
                details=details or [], images=images or [], reliability=RELI.get(id, '-'))

def detect_type(d):
    if d[:3] == b'\xff\xd8\xff': return 'jpeg'
    if d[:8] == b'\x89PNG\r\n\x1a\n': return 'png'
    if d[:4] == b'RIFF' and d[8:12] == b'WEBP': return 'webp'
    if d[:3] == b'GIF': return 'gif'
    if d[:2] == b'BM': return 'bmp'
    if d[:4] in (b'II*\x00', b'MM\x00*'): return 'tiff'
    if d[:5] == b'%PDF-': return 'pdf'
    return 'unknown'

def shannon(d):
    c = np.bincount(np.frombuffer(d, np.uint8), minlength=256); p = c[c > 0] / len(d)
    return float(-(p * np.log2(p)).sum())

def heat(a):
    a = np.clip(a, 0, 1); r = np.clip(1.5 - abs(4 * a - 3), 0, 1); gg = np.clip(1.5 - abs(4 * a - 2), 0, 1); b = np.clip(1.5 - abs(4 * a - 1), 0, 1)
    return Image.fromarray((np.stack([r, gg, b], -1) * 255).astype(np.uint8))

class Ctx:
    def __init__(self, sid): self.sid = sid; self.orient = 1; self.dir = os.path.join(SCANS, sid); os.makedirs(self.dir, exist_ok=True)
    def save(self, name, pil):
        if self.orient in ORIENT: pil = pil.transpose(ORIENT[self.orient])
        pil = pil.convert('RGB'); pil.thumbnail((1600, 1600)); pil.save(os.path.join(self.dir, name + '.jpg'), quality=88); return name

def clean(v):
    if isinstance(v, bytes): return v[:40].hex() if len(v) > 40 or not v.isascii() else v.decode('ascii', 'ignore')
    try:
        if hasattr(v, 'numerator'): return str(round(float(v), 5))
    except Exception: pass
    if isinstance(v, (tuple, list)): return ', '.join(str(clean(i)) for i in v[:8])
    return str(v)[:120]

def dms(v, ref):
    try:
        d = float(v[0]) + float(v[1]) / 60 + float(v[2]) / 3600; return round(-d if ref in ('S', 'W') else d, 6)
    except Exception: return None

# ------------------------------------------------------------------ analysis modules
def mod_integrity(data, fname, ftype):
    ext = os.path.splitext(fname)[1].lower().lstrip('.')
    d = [("MD5", hashlib.md5(data).hexdigest()), ("SHA-1", hashlib.sha1(data).hexdigest()), ("SHA-256", hashlib.sha256(data).hexdigest()),
         ("Size", f"{len(data)/1024:.1f} KB"), ("Real file type", ftype), ("Entropy", f"{shannon(data):.2f} / 8.0")]
    risk, notes = 0, []
    if ftype in EXT and ext and ext not in EXT[ftype]: risk += 35; notes.append(f"File extension .{ext} does not match the real type ({ftype})")
    trail = 0
    if ftype == 'jpeg':
        i = data.rfind(b'\xff\xd9'); trail = len(data) - (i + 2) if i > 0 else 0
    elif ftype == 'png':
        i = data.rfind(b'IEND'); trail = len(data) - (i + 8) if i > 0 else 0
    if trail > 64: risk += 40; notes.append(f"{trail} bytes of extra data after the end of the image (possible hidden or appended payload)"); d.append(("Trailing bytes", trail))
    return M('integrity', "File integrity and hashes", 'tamper', min(risk, 100), 1.0, "; ".join(notes) or "File type matches its extension and no appended data was found.", d)

def exif_thumb(data):
    i = 2
    while i < len(data) - 4 and data[i] == 0xFF:
        mk = data[i + 1]; ln = struct.unpack('>H', data[i + 2:i + 4])[0]
        if mk == 0xE1 and data[i + 4:i + 10] == b'Exif\x00\x00':
            seg = data[i + 10:i + 2 + ln]; j = seg.find(b'\xff\xd8\xff', 8)
            if j > 0:
                try: return Image.open(BytesIO(seg[j:])).convert('L')
                except Exception: return None
        if mk == 0xDA: break
        i += 2 + ln
    return None

def mod_metadata(img, data, ftype, ctx):
    exif = img.getexif(); rows, raw = [], {}
    try:
        items = list(exif.items())
        try: items += list(exif.get_ifd(IFD.Exif).items())
        except Exception: pass
        for tid, val in items:
            tag = ExifTags.TAGS.get(tid, str(tid))
            if tag in ('MakerNote', 'UserComment', 'PrintImageMatching', 'ExifOffset'): continue
            raw[tag] = clean(val); rows.append((tag, raw[tag]))
    except Exception: pass
    ctx.orient = int(exif.get(274, 1) or 1) if exif else 1
    make, model, soft = raw.get('Make', ''), raw.get('Model', ''), raw.get('Software', '')
    dt, dto = raw.get('DateTime', ''), raw.get('DateTimeOriginal', ''); lat = lon = None
    try:
        gp = exif.get_ifd(IFD.GPSInfo)
        if gp: lat, lon = dms(gp.get(GPS.GPSLatitude), gp.get(GPS.GPSLatitudeRef)), dms(gp.get(GPS.GPSLongitude), gp.get(GPS.GPSLongitudeRef))
    except Exception: pass
    low = data[:400000].lower(); has_xmp, has_iptc, has_icc = b'<x:xmpmeta' in low, b'photoshop 3.0' in low, b'icc_profile' in low
    xmp_hist = bool(re.search(rb'stevt:action|xmpmm:history|photoshop:history', low)); risk, notes = 0, []
    sw_hit = [s for s in EDIT_SW if s in soft.lower() or s in raw.get('ProcessingSoftware', '').lower() or (has_xmp and s.encode() in low)]
    if sw_hit: risk += 65; notes.append(f"Editing software traces found: {', '.join(sorted(set(sw_hit)))}")
    if xmp_hist: risk += 20; notes.append("XMP edit history is present")
    if dt and dto and dt != dto:
        try:
            a, b = [datetime.strptime(x, "%Y:%m:%d %H:%M:%S") for x in (dt, dto)]
            if abs((a - b).total_seconds()) > 120: risk += 20; notes.append(f"Modified date ({dt}) differs from capture date ({dto})")
        except Exception: pass
    stripped = len(raw) == 0; cam = bool(make or model)
    if stripped: notes.append("No EXIF data (screenshot, messaging app or social media export, or metadata was removed). Less evidence is available."); risk = max(risk, 10)
    if ftype == 'jpeg':
        th = exif_thumb(data)
        if th is not None:
            try:
                main = ImageOps.exif_transpose(img.convert('RGB')).convert('L').resize(th.size)
                a, b = np.asarray(main, np.float32).ravel(), np.asarray(th, np.float32).ravel()
                cc = float(np.corrcoef(a, b)[0, 1]) if a.std() > 0 and b.std() > 0 else 1; rows.append(("Thumbnail correlation", f"{cc:.2f}"))
                if cc < 0.75: risk += 40; notes.append(f"The embedded EXIF thumbnail does not match the image (correlation {cc:.2f}); the image was likely changed after capture")
            except Exception: pass
    d = [("Camera", f"{make} {model}".strip() or "-"), ("Software", soft or "-"), ("Captured", dto or "-"), ("Modified", dt or "-"),
         ("XMP", "yes" if has_xmp else "no"), ("IPTC", "yes" if has_iptc else "no"), ("ICC profile", "yes" if has_icc else "no"), ("EXIF tags", len(raw))]
    m = M('metadata', "Metadata (EXIF / XMP / IPTC)", 'tamper', min(risk, 100), 1.3 if not stripped else 0.4, "; ".join(notes) or "Metadata is consistent and shows no editing traces.", d)
    m['_meta'] = dict(rows=rows, camera=cam, stripped=stripped, lat=lat, lon=lon, make=make, model=model, soft=soft, date=dto or dt); return m

def mod_ela(rgb, ctx, is_jpeg):
    h, w = rgb.size[1], rgb.size[0]
    if h < 64 or w < 64: return M('ela', "Error Level Analysis (ELA)", 'tamper', None, 0, "Image is too small for this test.")
    buf = BytesIO(); rgb.save(buf, 'JPEG', quality=90); buf.seek(0)
    dif = np.asarray(ImageChops.difference(rgb, Image.open(buf).convert('RGB')), np.float32).max(axis=2)
    ctx.save('ela', heat(dif / max(np.percentile(dif, 99.5), 1)))
    cells = dif[:h // 16 * 16, :w // 16 * 16].reshape(16, h // 16, 16, w // 16).mean(axis=(1, 3)); med = float(np.median(cells)); hot = float((cells > max(3 * med, 2.0)).mean())
    risk = min(100, hot * 450)
    s = "Some regions compress very differently from the rest, which can indicate a local edit." if risk >= 30 else "Compression levels are uniform. No obvious local edit."
    if not is_jpeg: s += " (ELA is less reliable on non-JPEG files.)"
    return M('ela', "Error Level Analysis (ELA)", 'tamper', risk, 1.2 if is_jpeg else 0.25, s, [("Median level", f"{med:.2f}"), ("Hot cells", f"{hot*100:.1f}%")], ['ela'])

def mod_noise(rgb, ctx):
    g_ = rgb.convert('L'); res = np.asarray(g_, np.float32) - np.asarray(g_.filter(ImageFilter.MedianFilter(3)), np.float32)
    B = 32; h, w = res.shape; gh, gw = h // B, w // B
    if gh < 4 or gw < 4: return M('noise', "Noise consistency", 'tamper', None, 0, "Image is too small for this test."), None
    blk = res[:gh * B, :gw * B].reshape(gh, B, gw, B).std(axis=(1, 3)); lg = np.log(blk + 0.1); med = np.median(lg)
    mad = np.median(abs(lg - med)) * 1.4826 + 1e-3; out = float((abs((lg - med) / mad) > 4).mean()); lvl = float(np.median(blk))
    ctx.save('noise', heat((lg - np.percentile(lg, 2)) / max(np.percentile(lg, 98) - np.percentile(lg, 2), 1e-3)).resize((gw * B, gh * B), Image.NEAREST))
    risk = min(100, out * 500)
    s = "Noise level differs strongly between regions, which can indicate content spliced in from another source." if risk >= 30 else "Noise pattern is consistent across the image."
    return M('noise', "Noise consistency", 'tamper', risk, 1.0, s, [("Median noise level", f"{lvl:.2f}"), ("Outlier blocks", f"{out*100:.1f}%")], ['noise']), lvl

def mod_jpeg(img, data):
    q = getattr(img, 'quantization', None)
    if not q: return M('jpeg', "JPEG compression", 'tamper', None, 0, "Not a JPEG file.")
    t = np.array(q[0], np.float32)
    if len(t) != 64: return M('jpeg', "JPEG compression", 'tamper', None, 0, "Unusual quantization table.")
    s = float(t.mean() / STD_LUM.mean()); est = int(max(1, min(100, 5000 / (s * 100) if s >= 1 else (200 - s * 100) / 2)))
    dqt = data.count(b'\xff\xdb'); risk, notes = 0, []
    if dqt > 4: risk += 35; notes.append(f"{dqt} quantization tables found, so the file may have been saved several times")
    if est < 70: risk += 15; notes.append(f"Low estimated JPEG quality ({est}); the image was re-saved or heavily compressed")
    return M('jpeg', "JPEG compression", 'tamper', min(risk, 100), 0.6, "; ".join(notes) or "Compression structure looks normal.", [("Estimated quality", est), ("Quantization table markers", dqt)])

def mod_copymove(rgb, ctx):
    if not HAS_CV2: return M('copymove', "Copy-move (clone) detection", 'tamper', None, 0, "OpenCV is not installed.")
    sm = rgb.convert('L'); sm.thumbnail((1200, 1200)); arr = np.array(sm)
    kp, des = cv2.ORB_create(nfeatures=3000).detectAndCompute(arr, None)
    if des is None or len(kp) < 40: return M('copymove', "Copy-move (clone) detection", 'tamper', None, 0, "Too few image features (plain or smooth image).")
    knn = cv2.BFMatcher(cv2.NORM_HAMMING).knnMatch(des, des, k=3); vec = []
    for lst in knn:
        c = [m for m in lst if m.trainIdx != m.queryIdx]
        if len(c) < 2: continue
        m, n = c[0], c[1]
        if m.distance > 0.75 * n.distance or m.distance > 64: continue
        p1, p2 = kp[m.queryIdx].pt, kp[m.trainIdx].pt; dx, dy = p2[0] - p1[0], p2[1] - p1[1]
        if math.hypot(dx, dy) < 40: continue
        if dx < 0 or (dx == 0 and dy < 0): dx, dy, p1, p2 = -dx, -dy, p2, p1
        vec.append((round(dx / 8), round(dy / 8), p1, p2))
    cnt = Counter((a, b) for a, b, _, _ in vec); best, bn = None, 0
    for (a, b) in cnt:
        s = sum(cnt.get((a + i, b + j), 0) for i in (-1, 0, 1) for j in (-1, 0, 1))
        if s > bn: best, bn = (a, b), s
    vis = cv2.cvtColor(arr, cv2.COLOR_GRAY2BGR)
    if best:
        for a, b, p1, p2 in vec:
            if abs(a - best[0]) <= 1 and abs(b - best[1]) <= 1:
                cv2.line(vis, (int(p1[0]), int(p1[1])), (int(p2[0]), int(p2[1])), (0, 255, 0), 1); cv2.circle(vis, (int(p1[0]), int(p1[1])), 4, (0, 0, 255), -1); cv2.circle(vis, (int(p2[0]), int(p2[1])), 4, (255, 0, 0), -1)
    ctx.save('copymove', Image.fromarray(cv2.cvtColor(vis, cv2.COLOR_BGR2RGB)))
    risk = 88 if bn >= 12 else 40 if bn >= 6 else 5
    s = (f"{bn} feature matches share the same shift, a strong sign of a cloned region." if bn >= 12 else
         f"{bn} consistent matches: a weak sign (repeating patterns such as walls or tiles can cause this)." if bn >= 6 else "No duplicated region found.")
    return M('copymove', "Copy-move (clone) detection", 'tamper', risk, 1.1, s, [("Keypoints", len(kp)), ("Filtered matches", len(vec)), ("Largest same-shift cluster", bn)], ['copymove'])

def mod_ai(img, data, ftype, meta, noise_lvl, rgb):
    low = data[:3_000_000].lower(); hits = [s.decode('latin1') for s in AI_STR if s in low]
    for k, v in (img.info or {}).items():
        if isinstance(v, str) and any(x.decode() in (k + v).lower() for x in AI_STR[:12]): hits.append(f"PNG text:{k}")
    c2pa = (b'c2pa' in low) or (b'jumb' in low and b'c2pa' in data[:3_000_000])
    d = [("Content Credentials (C2PA) marker", "present (signature not verified here)" if c2pa else "not found")]
    risk, notes, weak = 0, [], 0
    if hits: risk = 92; notes.append(f"AI generator traces found in the file: {', '.join(sorted(set(hits))[:5])}")
    w, h = rgb.size
    if not meta['camera'] and ftype in ('png', 'webp'): weak += 12
    if (w == h and w in (512, 768, 1024, 1536, 2048)) or (w % 64 == 0 and h % 64 == 0 and max(w, h) <= 2048 and not meta['camera']): weak += 15; d.append(("Typical AI resolution", f"{w}x{h}"))
    if noise_lvl is not None and noise_lvl < 1.0: weak += 15; notes.append("Unnaturally smooth noise floor")
    try:
        g_ = np.asarray(rgb.convert('L'), np.float32); cy, cx = g_.shape[0] // 2, g_.shape[1] // 2; c = g_[max(cy - 256, 0):cy + 256, max(cx - 256, 0):cx + 256]
        F = np.abs(np.fft.fftshift(np.fft.fft2(c - c.mean()))) ** 2; yy, xx = np.indices(F.shape); rr = np.hypot(yy - F.shape[0] / 2, xx - F.shape[1] / 2) / (min(F.shape) / 2)
        hf = float(F[rr > 0.5].sum() / (F.sum() + 1e-9)); d.append(("High-frequency energy ratio", f"{hf:.5f}"))
        if hf < 0.0004 and not meta['camera']: weak += 12
    except Exception: pass
    if not hits: risk = min(55, weak)
    if c2pa and b'trainedalgorithmicmedia' in low: risk = max(risk, 95)
    if not hits and not notes: notes.append("No generator traces found. This result uses statistical hints only")
    d.append(("Method", "Metadata, C2PA marker and weak statistical hints. No trained deep-learning classifier is used."))
    return M('ai', "AI-generated indicators", 'ai', risk, 1.0, "; ".join(notes) + ("" if hits else ". Pixel-level AI detection would need a trained model."), d)

def mod_stego(rgb, ftype):
    if ftype in ('png', 'bmp', 'tiff', 'webp') and rgb.size[0] * rgb.size[1] > 40000:
        a = np.asarray(rgb); rs = []
        for ch in range(3):
            hs = np.bincount(a[..., ch].ravel(), minlength=256).astype(float); ev, od = hs[0::2], hs[1::2]; rs.append(float(np.mean(np.abs(ev - od) / (ev + od + 1))))
        r = float(np.mean(rs)); lsb = float(np.mean(a & 1)); risk = 55 if (r < 0.01 and abs(lsb - 0.5) < 0.01) else 0
        return M('stego', "Hidden data (steganography)", 'tamper', risk, 0.5, "Least-significant-bit planes look random, which may indicate hidden data." if risk else "No steganography pattern found.", [("Pair-of-values ratio", f"{r:.4f}"), ("LSB ones ratio", f"{lsb:.3f}")])
    return M('stego', "Hidden data (steganography)", 'info', None, 0, "The LSB test applies to lossless images only. Appended data is checked in the integrity module.")

def mod_phash(rgb):
    g_ = rgb.convert('L'); a = np.asarray(g_.resize((8, 8), Image.LANCZOS), np.float32); ah = (a > a.mean()).ravel()
    dd = np.asarray(g_.resize((9, 8), Image.LANCZOS), np.float32); dh = (dd[:, 1:] > dd[:, :-1]).ravel()
    p = np.asarray(g_.resize((32, 32), Image.LANCZOS), np.float32); C = np.array([[math.sqrt((1 if k == 0 else 2) / 32) * math.cos((2 * n + 1) * k * math.pi / 64) for n in range(32)] for k in range(32)])
    dc = (C @ p @ C.T)[:8, :8].ravel(); ph = dc > np.median(dc[1:]); hx = lambda b: f"{int(''.join('1' if x else '0' for x in b), 2):016x}"
    return M('phash', "Perceptual hashes", 'info', None, 0, "Fingerprints used to match resized or re-compressed copies of the same photo.", [("aHash", hx(ah)), ("dHash", hx(dh)), ("pHash", hx(ph))])

def mod_faces(rgb):
    title = "Face-region check (no identification)"
    if not HAS_CV2: return M('faces', title, 'info', None, 0, "OpenCV is not installed.")
    try:
        hp = os.path.join(getattr(cv2.data, 'haarcascades', ''), 'haarcascade_frontalface_default.xml')
        if not os.path.exists(hp): return M('faces', title, 'info', None, 0, "Face detector file not available; skipped.")
        f = cv2.CascadeClassifier(hp).detectMultiScale(np.array(rgb.convert('L')), 1.2, 6, minSize=(60, 60))
        if len(f) == 0: return M('faces', title, 'info', None, 0, "No frontal face detected.")
        buf = BytesIO(); rgb.save(buf, 'JPEG', quality=90); buf.seek(0)
        e = np.asarray(ImageChops.difference(rgb, Image.open(buf).convert('RGB')), np.float32).max(axis=2); mask = np.zeros(e.shape, bool)
        for (x, y, w, h) in f: mask[y:y + h, x:x + w] = True
        ratio = float(e[mask].mean()) / (float(e[~mask].mean()) + 1e-3); risk = 55 if ratio > 2.2 or ratio < 0.35 else 5
        return M('faces', title, 'tamper', risk, 0.6, f"{len(f)} face(s) found. " + ("The face region compresses differently from the rest of the image, which can indicate retouching or a face swap." if risk > 30 else "The face region matches the rest of the image."),
                 [("Faces (count only)", len(f)), ("Face / background ELA ratio", f"{ratio:.2f}"), ("Identification", "disabled by design")])
    except Exception as ex:
        return M('faces', title, 'info', None, 0, f"Skipped: {ex}")

def analyze_pdf(data):
    t = data[:2_000_000]
    def f(k):
        m = re.search(rb'/' + k + rb'\s*\(([^)]{0,120})\)', t); return m.group(1).decode('latin1') if m else ''
    prod, creator, cd, md = f(b'Producer'), f(b'Creator'), f(b'CreationDate'), f(b'ModDate'); eofs = data.count(b'%%EOF'); risk, notes = 0, []
    if eofs > 1: risk += 35; notes.append(f"{eofs} revisions found, so the file was edited after it was created")
    if any(s in (prod + creator).lower() for s in EDIT_SW + ['ilovepdf', 'smallpdf', 'sejda', 'pdf-xchange']): risk += 30; notes.append(f"Editor or online tool traces: {prod} {creator}")
    if cd and md and cd != md: risk += 15; notes.append("Modification date differs from creation date")
    if b'/JavaScript' in t or b'/Launch' in t: risk += 25; notes.append("Active content (JavaScript or Launch action) is present")
    return [M('pdf', "PDF structure and metadata", 'tamper', min(risk, 100), 1.0, "; ".join(notes) or "No obvious edit traces.",
              [("Producer", prod or '-'), ("Creator", creator or '-'), ("Created", cd or '-'), ("Modified", md or '-'), ("Revisions", eofs)])]

def aggregate(mods, meta):
    def wavg(kind):
        xs = [(m['risk'], m['weight']) for m in mods if m['kind'] == kind and m['risk'] is not None and m['weight'] > 0]
        return (sum(r * w for r, w in xs) / sum(w for _, w in xs), len(xs)) if xs else (0, 0)
    t, nt = wavg('tamper'); ai_m = [m for m in mods if m['id'] == 'ai']; ai = ai_m[0]['risk'] if ai_m else 0
    strong = max([m['risk'] for m in mods if m['kind'] == 'tamper' and m['id'] != 'integrity' and m['risk'] is not None and m['weight'] >= 0.9] or [0])
    if strong >= 60: t = max(t, strong * 0.9)
    flags = [m for m in mods if m['id'] == 'integrity' and (m['risk'] or 0) >= 35]
    stripped = meta.get('stripped', False) if meta else True; cam = meta.get('camera', False) if meta else False
    if ai >= 80: v, conf = "Likely AI-Generated", ai
    elif t >= 55: v, conf = "Likely Edited", t
    elif ai >= 60: v, conf = "Likely AI-Generated", ai
    elif nt >= 3 and t < 25 and ai < 35 and cam and not stripped and not flags: v, conf = "Authentic", 100 - max(t, ai)
    else: v, conf = "Inconclusive", 50
    notes = [f"Red flag: {m['summary']}" for m in flags]
    if v == "Inconclusive": notes.append("No clear tampering was found, but there is not enough evidence (such as camera metadata) to call it authentic." if t < 30 and ai < 35 else "Signals are mixed. Expert review is recommended.")
    return dict(evidence='Strong' if nt >= 5 and not stripped else 'Moderate' if nt >= 3 else 'Weak', verdict=v, confidence=round(conf), tamper=round(t), ai=round(ai),
                authenticity=max(0, 100 - round(max(t, ai))), notes=notes)

def analyze(data, fname, owner_id):
    sid = uuid.uuid4().hex[:16]; ftype = detect_type(data); mods, meta, prev, dims = [], {}, None, (0, 0)
    if ftype == 'unknown': raise ValueError("Unsupported file type. Please upload JPEG, PNG, WEBP, GIF, BMP, TIFF or PDF.")
    ctx = Ctx(sid)
    try:
        mods.append(mod_integrity(data, fname, ftype))
        if ftype == 'pdf': mods += analyze_pdf(data)
        else:
            img = Image.open(BytesIO(data)); img.load(); dims = img.size
            if dims[0] * dims[1] > MAX_MP * 1e6: raise ValueError(f"Image is too large (maximum {MAX_MP} megapixels).")
            rgb = img.convert('RGB'); is_j = ftype == 'jpeg'
            mm = mod_metadata(img, data, ftype, ctx); meta = mm.pop('_meta'); mods.append(mm)
            ctx.save('original', rgb); prev = 'original'; mods.append(mod_ela(rgb, ctx, is_j)); nm, lvl = mod_noise(rgb, ctx); mods.append(nm)
            if is_j: mods.append(mod_jpeg(img, data))
            mods += [mod_copymove(rgb, ctx), mod_faces(rgb), mod_stego(rgb, ftype), mod_ai(img, data, ftype, meta, lvl, rgb), mod_phash(rgb)]
        agg = aggregate(mods, meta); now = time.time()
        rep = dict(id=sid, filename=os.path.basename(fname)[:120], ftype=ftype, width=dims[0], height=dims[1], created=datetime.utcfromtimestamp(now).isoformat(timespec='seconds') + 'Z',
                   expires=datetime.utcfromtimestamp(now + RETENTION_H * 3600).strftime('%Y-%m-%d %H:%M UTC'), sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
                   meta=meta, modules=mods, summary=agg, preview=prev, tool=f"Forensix PRO v{VERSION}",
                   disclaimer="Automated indicators, not legal proof. Have a human expert review critical evidence.")
        rep['report_hash'] = hashlib.sha256(json.dumps(rep, sort_keys=True, default=str).encode()).hexdigest()
        db = get_db(); db.execute("INSERT INTO scans(id,user_id,filename,verdict,score,report,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                                  (sid, owner_id, rep['filename'], agg['verdict'], agg['authenticity'], json.dumps(rep, default=str), now, now + RETENTION_H * 3600)); db.commit()
        return rep
    except Exception:
        shutil.rmtree(ctx.dir, ignore_errors=True); raise

def build_pdf(r):
    buf = BytesIO(); doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=40, bottomMargin=36); st = getSampleStyleSheet()
    H = ParagraphStyle('h', parent=st['Heading2'], textColor=colors.HexColor('#1e40af'), fontSize=12, spaceBefore=10); N = ParagraphStyle('n', parent=st['Normal'], fontSize=8.5, leading=12)
    S = r['summary']; story = [Paragraph("Forensix PRO - Forensic Report", ParagraphStyle('t', parent=st['Title'], fontSize=18)), Paragraph(f"Report ID {r['id']} | Generated {r['created']} | {r['tool']}", N), Spacer(1, 8)]
    t = Table([[f"File: {r['filename']}", f"Verdict: {S['verdict']}"], [f"Type: {r['ftype']}  {r['width']}x{r['height']}", f"Authenticity {S['authenticity']}% | Tamper {S['tamper']}% | AI {S['ai']}%"]], colWidths=[3.2 * inch, 4 * inch])
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0f172a')), ('TEXTCOLOR', (0, 0), (-1, -1), colors.white), ('FONTSIZE', (0, 0), (-1, -1), 9), ('PADDING', (0, 0), (-1, -1), 8)]))
    story += [t, Spacer(1, 6)] + [Paragraph(n, N) for n in S['notes']] + [Paragraph("Module results", H)]
    rows = [["Module", "Status", "Risk", "Finding"]] + [[Paragraph(m['title'], N), m['status'].upper(), '-' if m['risk'] is None else f"{m['risk']}%", Paragraph(m['summary'][:300], N)] for m in r['modules']]
    mt = Table(rows, colWidths=[1.7 * inch, 0.6 * inch, 0.5 * inch, 4.4 * inch], repeatRows=1)
    mt.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')), ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#cbd5e1')), ('FONTSIZE', (0, 0), (-1, -1), 8), ('VALIGN', (0, 0), (-1, -1), 'TOP')]))
    story += [mt, Paragraph("Hashes", H), Paragraph(f"SHA-256: {r['sha256']}<br/>MD5: {r['md5']}", N)]
    mm = r.get('meta') or {}
    if mm.get('lat') is not None: story += [Paragraph("GPS", H), Paragraph(f"{mm['lat']}, {mm['lon']}", N)]
    for nm in ('original', 'ela', 'noise', 'copymove'):
        p = os.path.join(SCANS, r['id'], nm + '.jpg')
        if os.path.exists(p):
            w, h = Image.open(p).size; sc = min(3.3 * inch / w, 2.6 * inch / h); story += [Paragraph(nm.upper(), H), RLImage(p, width=w * sc, height=h * sc)]
    story += [Spacer(1, 10), Paragraph(f"Report integrity hash (SHA-256): {r['report_hash']}", N), Paragraph(r['disclaimer'], N)]
    doc.build(story); buf.seek(0); return buf

# ------------------------------------------------------------------ templates
CSS = """:root{--bg:#0a0e1a;--p:rgba(255,255,255,.05);--b:rgba(255,255,255,.1);--t:#e8ecf8;--m:#9aa5c3;--a:#6366f1;--a2:#22d3ee;--g:#22c55e;--y:#f59e0b;--r:#ef4444}
*{box-sizing:border-box;font-family:Inter,"Segoe UI",system-ui,sans-serif}
body{margin:0;color:var(--t);min-height:100vh;background:radial-gradient(1000px 560px at 85% -10%,rgba(99,102,241,.25),transparent 60%),radial-gradient(800px 480px at -10% 110%,rgba(34,211,238,.14),transparent 60%),var(--bg)}
a{color:var(--a2);text-decoration:none}a:hover{text-decoration:underline}h1,h2,h3{margin:0 0 8px}small,.m{color:var(--m)}
.app{display:grid;grid-template-columns:220px 1fr;min-height:100vh}
.side{padding:20px 14px;border-right:1px solid var(--b);background:rgba(8,11,22,.7);position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:6px}
.logo{font-weight:800;font-size:22px;margin:0 8px 16px}.logo span{background:linear-gradient(90deg,var(--a),var(--a2));-webkit-background-clip:text;background-clip:text;color:transparent}
.nav{display:flex;flex-direction:column;gap:2px}.nav a,.nav button{padding:10px 12px;border-radius:12px;color:var(--m);font-size:14px;font-weight:600;background:none;border:0;text-align:left;cursor:pointer;width:100%}.nav a:hover,.nav button:hover{background:var(--p);color:var(--t);text-decoration:none}
.main{padding:24px;max-width:1200px;width:100%}
@media(max-width:860px){.app{grid-template-columns:1fr}.side{position:static;height:auto}.nav{flex-direction:row;flex-wrap:wrap}.nav a,.nav button{width:auto}.main{padding:14px}}
.card{background:var(--p);border:1px solid var(--b);border-radius:18px;padding:20px;margin-bottom:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:860px){.grid2{grid-template-columns:1fr}}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}@media(max-width:860px){.stats{grid-template-columns:repeat(2,1fr)}}
.stat{background:var(--p);border:1px solid var(--b);border-radius:16px;padding:16px}.stat b{font-size:28px;display:block;margin-top:4px}.stat.g b{color:var(--g)}.stat.r b{color:var(--r)}.stat.y b{color:var(--y)}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:9px 6px;border-bottom:1px solid var(--b);vertical-align:top;word-break:break-word;text-align:left}td:first-child{color:var(--m);width:36%}.clk{cursor:pointer}.clk:hover td{background:rgba(99,102,241,.12)}
.btn{display:inline-block;padding:10px 18px;border-radius:12px;background:linear-gradient(90deg,var(--a),#8b5cf6);color:#fff;border:0;font-weight:700;font-size:13px;cursor:pointer}.btn:hover{text-decoration:none;opacity:.92}.btn.l{background:var(--p);border:1px solid var(--b);color:var(--t)}.btn.r{background:linear-gradient(90deg,#dc2626,#f43f5e)}
input,select{width:100%;padding:11px;border:1px solid var(--b);background:rgba(255,255,255,.06);color:var(--t);border-radius:12px;margin:5px 0 10px;font-size:14px}input[type=file]{padding:9px}
.drop{display:block;border:2px dashed rgba(34,211,238,.55);border-radius:20px;padding:38px 20px;text-align:center;cursor:pointer;background:rgba(99,102,241,.08)}.drop.on{background:rgba(34,211,238,.18)}
.badge{padding:3px 10px;border-radius:99px;font-size:11px;font-weight:800;display:inline-block}.ok{background:rgba(34,197,94,.18);color:#4ade80}.warn{background:rgba(245,158,11,.2);color:#fbbf24}.bad{background:rgba(239,68,68,.2);color:#f87171}.na,.info{background:rgba(148,163,184,.18);color:#cbd5e1}.v{background:rgba(99,102,241,.25);color:#c7d2fe}
.bar{height:9px;background:rgba(255,255,255,.12);border-radius:9px;overflow:hidden;margin:5px 0 12px}.bar i{display:block;height:100%;border-radius:9px}
.hero{border-radius:22px;padding:22px;margin-bottom:16px;display:flex;gap:22px;align-items:center;flex-wrap:wrap;color:#fff;border:1px solid var(--b)}.hero .tx{flex:1;min-width:230px}.hero h1{font-size:28px}
.V-Authentic{background:linear-gradient(135deg,#064e3b,#059669)}.V-Likely_Edited{background:linear-gradient(135deg,#7c2d12,#dc2626)}.V-Likely_AI-Generated{background:linear-gradient(135deg,#581c87,#db2777)}.V-Inconclusive{background:linear-gradient(135deg,#1e293b,#475569)}
.gauge{width:130px;height:130px}.gt{fill:none;stroke:rgba(255,255,255,.2);stroke-width:9}.gv{fill:none;stroke:#fff;stroke-width:9;stroke-linecap:round}.gn{fill:#fff;font-size:26px;font-weight:800}.gl{fill:#e2e8f0;font-size:8px}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}.tabs button,.seg a{border:1px solid var(--b);background:var(--p);color:var(--m);padding:8px 16px;border-radius:99px;font-weight:700;cursor:pointer;font-size:13px}.tabs button.on,.seg a.on{background:linear-gradient(90deg,var(--a),#8b5cf6);color:#fff;border-color:transparent}
.seg{display:flex;gap:8px;margin-bottom:16px}.seg a:hover{text-decoration:none}
.viewer{position:relative;margin-bottom:10px}.viewer img{width:100%;display:block;border-radius:12px}.viewer .over{position:absolute;left:0;top:0;height:100%;object-fit:fill}
.mod{border:1px solid var(--b);border-radius:14px;padding:14px;margin-bottom:10px;background:rgba(255,255,255,.03)}.err{color:#f87171}.note{color:var(--a2);font-size:13px;margin:8px 0}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:14px;font-size:14px;border:1px solid var(--b)}.flash.error{background:rgba(239,68,68,.15);color:#fca5a5}.flash.success{background:rgba(34,197,94,.15);color:#86efac}.flash.info{background:rgba(99,102,241,.18);color:#c7d2fe}
.authbox{max-width:420px;margin:40px auto}label{font-size:13px;color:var(--m)}code,pre{background:rgba(255,255,255,.08);padding:2px 6px;border-radius:6px;font-size:12px;word-break:break-all}pre{padding:12px;overflow:auto;white-space:pre-wrap}"""

GLOBAL_JS = """var CSRF="{{ csrf_val }}";
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
async function loadReport(id){var box=document.getElementById('result');if(!box){location.href='/report/'+id;return}
 box.innerHTML='<div class="card">Loading report...</div>';try{var r=await fetch('/report/'+id+'/partial');if(!r.ok)throw new Error('Report not found or expired');box.innerHTML=await r.text();box.scrollIntoView({behavior:'smooth'})}catch(e){box.innerHTML='<div class="card err">'+esc(e.message)+'</div>'}}
document.addEventListener('click',function(e){
 var t=e.target.closest('[data-tab]');if(t){var rep=t.closest('.rep');rep.querySelectorAll('[data-tab]').forEach(function(x){x.classList.toggle('on',x===t)});
  rep.querySelectorAll('.tp').forEach(function(p){p.style.display=(p.dataset.panel===t.dataset.tab)?'block':'none'});return}
 var v=e.target.closest('[data-view]');if(v){var rp=v.closest('.rep'),ov=rp.querySelector('.over'),sl=rp.querySelector('[data-opacity]');
  rp.querySelectorAll('[data-view]').forEach(function(x){x.classList.toggle('on',x===v)});
  if(v.dataset.view==='none'){ov.style.display='none'}else{ov.src='/img/'+rp.dataset.id+'/'+v.dataset.view;ov.style.display='block';ov.style.opacity=sl.value/100}return}
 var l=e.target.closest('[data-load]');if(l){loadReport(l.dataset.load)}});
document.addEventListener('input',function(e){if(e.target.matches('[data-opacity]')){e.target.closest('.rep').querySelector('.over').style.opacity=e.target.value/100}});
document.addEventListener('submit',function(e){var m=e.target.getAttribute('data-confirm');if(m&&!confirm(m))e.preventDefault()});"""

TPL = {
'base.html': """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title or 'Forensix PRO' }}</title><style>""" + CSS + """</style></head><body>
<div class="app"><aside class="side"><div class="logo">Forensix <span>PRO</span></div>
<nav class="nav"><a href="/">Dashboard</a><a href="/#compare">Compare images</a><a href="/selftest">Accuracy self-test</a>{% if user %}<a href="/account">Account and API</a>{% endif %}<a href="/privacy">Privacy</a></nav>
<div style="flex:1"></div><nav class="nav">{% if user %}<small style="padding:0 12px">Signed in as <b>{{user.username}}</b></small><form method="post" action="/logout">{{csrf}}<button type="submit">Log out</button></form>
{% else %}<a href="/login">Log in</a><a href="/signup">Sign up</a>{% endif %}</nav></aside>
<main class="main">{% for cat,msg in get_flashed_messages(with_categories=true) %}<div class="flash {{cat}}">{{msg}}</div>{% endfor %}{% block c %}{% endblock %}</main></div><script nonce="{{ nonce }}">""" + GLOBAL_JS + """</script></body></html>""",

'auth.html': """{% extends 'base.html' %}{% block c %}<div class="card authbox"><h2>{{ 'Create your account' if mode=='signup' else 'Welcome back' }}</h2>
<p class="m" style="margin-top:0">{{ 'Free account. Your photos are never stored permanently.' if mode=='signup' else 'Log in to manage your API key and account.' }}</p>
{% if error %}<div class="flash error">{{error}}</div>{% endif %}
<form method="post" autocomplete="on">{{csrf}}<input type="hidden" name="next" value="{{next}}">
<label for="username">{{ 'Username' if mode=='signup' else 'Username or email' }}</label><input id="username" name="username" value="{{form.username or ''}}" required autofocus autocomplete="username" {% if mode=='signup' %}minlength="3" maxlength="30" pattern="[A-Za-z0-9_.\\-]+" title="Letters, numbers, dot, dash, underscore"{% endif %}>
{% if mode=='signup' %}<label for="email">Email</label><input id="email" name="email" type="email" value="{{form.email or ''}}" required autocomplete="email">{% endif %}
<label for="password">Password {{ '(at least 8 characters)' if mode=='signup' else '' }}</label><input id="password" name="password" type="password" required minlength="{{ 8 if mode=='signup' else 1 }}" autocomplete="{{ 'new-password' if mode=='signup' else 'current-password' }}">
{% if mode=='signup' %}<label for="password2">Confirm password</label><input id="password2" name="password2" type="password" required minlength="8" autocomplete="new-password">{% endif %}
<button class="btn" style="width:100%" type="submit">{{ 'Create account' if mode=='signup' else 'Log in' }}</button></form>
<p class="m" style="margin-bottom:0">{% if mode=='signup' %}Already have an account? <a href="/login">Log in</a>{% else %}New here? <a href="/signup">Create an account</a>{% endif %}</p>
{% if mode!='signup' %}<p class="m" style="margin-bottom:0;font-size:12px">Forgot your password? Ask the site administrator to reset it.</p>{% endif %}</div>{% endblock %}""",

'account.html': """{% extends 'base.html' %}{% block c %}<h1>Account</h1><div class="grid2">
<div class="card"><h3>Profile</h3><table><tr><td>Username</td><td>{{user.username}}</td></tr><tr><td>Email</td><td>{{user.email}}</td></tr><tr><td>Member since</td><td>{{user.created_at}}</td></tr></table></div>
<div class="card"><h3>Change password</h3>{% if perr %}<div class="flash error">{{perr}}</div>{% endif %}<form method="post" action="/account/password">{{csrf}}<label>Current password</label><input name="current" type="password" required autocomplete="current-password">
<label>New password (at least 8 characters)</label><input name="new" type="password" required minlength="8" autocomplete="new-password"><label>Confirm new password</label><input name="new2" type="password" required minlength="8" autocomplete="new-password"><button class="btn" type="submit">Update password</button></form></div></div>
<div class="card"><h3>API access</h3>{% if key %}<div class="flash success">Your new API key (shown only once):<br><code>{{key}}</code></div>{% endif %}
<p class="m">Analyze images from your own code. Rate limit: 300 requests per hour.</p><pre>curl -H "X-API-Key: YOUR_KEY" -F image=@photo.jpg {{request.host_url}}api/analyze</pre>
<form method="post" action="/account/apikey">{{csrf}}<button class="btn" type="submit">{{ 'Regenerate API key' if user.api_key_hash else 'Generate API key' }}</button></form></div>
<div class="card"><h3>Delete account</h3><p class="m">Permanently deletes your account and all of your reports and images.</p>{% if derr %}<div class="flash error">{{derr}}</div>{% endif %}
<form method="post" action="/account/delete" data-confirm="Delete your account permanently? This cannot be undone.">{{csrf}}<label>Confirm with your password</label><input name="password" type="password" required autocomplete="current-password"><button class="btn r" type="submit">Delete my account</button></form></div>{% endblock %}""",

'stats.html': """<div class="stats"><div class="stat"><small>Total scans</small><b>{{stats.n}}</b></div><div class="stat g"><small>Authentic</small><b>{{stats.auth}}</b></div><div class="stat r"><small>Edited or AI</small><b>{{stats.flag}}</b></div><div class="stat y"><small>Inconclusive</small><b>{{stats.inc}}</b></div></div>""",

'recent.html': """<div class="card"><h3>Recent scans</h3><small>Click a scan to open its report here. Reports are deleted automatically after {{retention|int}} hours.</small><table style="margin-top:8px">
{% for x in rows[:10] %}<tr class="clk" data-load="{{x.id}}"><td style="width:45%">{{x.filename}}</td><td><span class="badge v">{{x.verdict}}</span></td><td>{{x.score}}%</td></tr>{% else %}<tr><td colspan="3">No scans yet. Upload a photo above to get started.</td></tr>{% endfor %}</table></div>""",

'index.html': """{% extends 'base.html' %}{% block c %}
<h1>Dashboard</h1><p class="m" style="margin-top:0">Upload a photo or PDF to check whether it was edited or AI-generated. Your files are never used to train AI.</p>
<div id="stats">{% include 'stats.html' %}</div>
<div class="seg"><a href="#analyze" id="s-analyze" class="on">Analyze</a><a href="#compare" id="s-compare">Compare two images</a></div>
<section id="pane-analyze">{% if error %}<div class="flash error">{{error}}</div>{% endif %}
<form method="post" enctype="multipart/form-data" id="f">{{csrf}}<label class="drop" id="dz" for="file"><div style="font-size:40px">&#128300;</div><h2>Drop a photo or PDF here, or click to upload</h2><p class="m" style="margin:0">You can also paste an image with Ctrl+V</p>
<small>JPEG, PNG, WEBP, GIF, BMP, TIFF, PDF. Up to 20 MB each, 10 files at a time.</small></label><noscript><button class="btn" type="submit">Analyze</button></noscript>
<input type="file" name="image" id="file" accept="image/*,.pdf" multiple style="position:absolute;left:-9999px"></form>
<div id="ustat" class="note"></div><div class="card" id="batchwrap" style="display:none"><h3>Batch results</h3><table id="batch"></table></div><div id="result"></div></section>
<section id="pane-compare" style="display:none"><div class="card"><h3>Compare an original with a suspected copy</h3><p class="m">Find out whether the second photo is an edited or re-shared version of the first. Neither photo is stored.</p>
<div class="grid2"><div><label>Original</label><input type="file" id="ca" accept="image/*"></div><div><label>Suspected copy</label><input type="file" id="cb" accept="image/*"></div></div><button class="btn" id="cgo" type="button">Compare</button><div id="cmp"></div></div></section>
<div id="recent">{% include 'recent.html' %}</div>
<script nonce="{{ nonce }}">
var dz=document.getElementById('dz'),fi=document.getElementById('file'),st=document.getElementById('ustat'),busy=false;
function pane(){var c=location.hash==='#compare';document.getElementById('pane-analyze').style.display=c?'none':'block';document.getElementById('pane-compare').style.display=c?'block':'none';
 document.getElementById('s-analyze').className=c?'':'on';document.getElementById('s-compare').className=c?'on':''}
window.addEventListener('hashchange',pane);pane();
async function refreshSide(){try{var r=await fetch('/ui/side');var j=await r.json();document.getElementById('stats').innerHTML=j.stats;document.getElementById('recent').innerHTML=j.recent}catch(e){}}
async function go(files){if(busy||!files||!files.length)return;busy=true;st.textContent='Analyzing '+files.length+' file(s). This can take a few seconds...';st.className='note';
 var fd=new FormData();fd.append('csrf',CSRF);Array.prototype.slice.call(files,0,10).forEach(function(f){fd.append('image',f)});
 try{var r=await fetch('/ui/upload',{method:'POST',body:fd});var j={};try{j=await r.json()}catch(x){}if(!r.ok)throw new Error(j.error||('Upload failed (HTTP '+r.status+')'));
  st.textContent='';var bw=document.getElementById('batchwrap');bw.style.display=j.results.length>1?'block':'none';
  document.getElementById('batch').innerHTML=j.results.map(function(x){return x.error?'<tr><td>'+esc(x.name)+'</td><td colspan="2" class="err">'+esc(x.error)+'</td></tr>':'<tr class="clk" data-load="'+x.id+'"><td>'+esc(x.name)+'</td><td><span class="badge v">'+esc(x.verdict)+'</span></td><td>'+x.authenticity+'%</td></tr>'}).join('');
  var first=j.results.find(function(x){return x.id});if(first){await loadReport(first.id)}else{st.textContent=j.results[0].error;st.className='note err'}refreshSide()}
 catch(e){st.textContent=e.message;st.className='note err'}busy=false;fi.value=''}
fi.addEventListener('change',function(){go(fi.files)});
['dragover','dragenter'].forEach(function(e){dz.addEventListener(e,function(x){x.preventDefault();dz.classList.add('on')})});
['dragleave','drop'].forEach(function(e){dz.addEventListener(e,function(x){x.preventDefault();dz.classList.remove('on')})});
dz.addEventListener('drop',function(x){go(x.dataTransfer.files)});window.addEventListener('paste',function(x){if(x.clipboardData&&x.clipboardData.files.length)go(x.clipboardData.files)});
document.getElementById('cgo').addEventListener('click',async function(){var a=document.getElementById('ca').files[0],b=document.getElementById('cb').files[0],out=document.getElementById('cmp');
 if(!a||!b){out.innerHTML='<p class="err">Please choose both photos.</p>';return}out.innerHTML='<p class="note">Comparing...</p>';
 var fd=new FormData();fd.append('csrf',CSRF);fd.append('a',a);fd.append('b',b);
 try{var r=await fetch('/ui/compare',{method:'POST',body:fd});var j=await r.json();if(!r.ok)throw new Error(j.error||'Comparison failed');
  out.innerHTML='<div class="hero V-'+(j.same?'Authentic':'Inconclusive')+'" style="margin-top:14px"><div class="tx"><h1>'+esc(j.verdict)+'</h1><p>Similarity '+j.similarity+'%. Changed pixels: '+j.changed+'%.</p></div></div><div class="grid2"><div><table><tr><td>aHash distance</td><td>'+j.ham.aHash+' / 64</td></tr><tr><td>dHash distance</td><td>'+j.ham.dHash+' / 64</td></tr><tr><td>pHash distance</td><td>'+j.ham.pHash+' / 64</td></tr><tr><td>Changed region</td><td>'+esc(j.region)+'</td></tr><tr><td>Note</td><td>'+esc(j.note)+'</td></tr></table></div><div><img alt="Difference map" style="width:100%;border-radius:12px" src="'+j.diff+'"><small>Red and yellow areas are where the two photos differ.</small></div></div>'}
 catch(e){out.innerHTML='<p class="err">'+esc(e.message)+'</p>'}});
</script>{% endblock %}""",

'partial.html': """{% set S=r.summary %}<div class="rep" data-id="{{r.id}}">
<div class="hero V-{{S.verdict|replace(' ','_')}}"><svg viewBox="0 0 120 120" class="gauge" role="img" aria-label="Authenticity score"><circle cx="60" cy="60" r="54" class="gt"/><circle cx="60" cy="60" r="54" class="gv" stroke-dasharray="{{(S.authenticity*3.393)|round(1)}} 339.3" transform="rotate(-90 60 60)"/>
<text x="60" y="62" text-anchor="middle" class="gn">{{S.authenticity}}%</text><text x="60" y="78" text-anchor="middle" class="gl">Authenticity</text></svg>
<div class="tx"><small style="color:#e2e8f0">Verdict for {{r.filename}}</small><h1>{{S.verdict}}</h1>{% for n in S.notes %}<p style="margin:4px 0">{{n}}</p>{% endfor %}<small style="color:#e2e8f0">Evidence strength: <b>{{S.evidence}}</b>. Verdict confidence: {{S.confidence}}%.</small></div>
<div style="min-width:210px"><b>Tamper risk: {{S.tamper}}%</b><div class="bar"><i style="width:{{S.tamper}}%;background:{{'#fca5a5' if S.tamper>=55 else '#fde68a' if S.tamper>=30 else '#86efac'}}"></i></div>
<b>AI-generated risk: {{S.ai}}%</b><div class="bar"><i style="width:{{S.ai}}%;background:{{'#f9a8d4' if S.ai>=60 else '#fde68a' if S.ai>=30 else '#86efac'}}"></i></div></div></div>
<div class="tabs"><button type="button" class="on" data-tab="ov">Summary</button>{% if r.preview %}<button type="button" data-tab="ev">Evidence viewer</button>{% endif %}<button type="button" data-tab="mo">All checks</button><button type="button" data-tab="me">Metadata and hashes</button><button type="button" data-tab="ac">Actions</button></div>
<div class="tp card" data-panel="ov"><h3>Why this verdict?</h3><ul>{% for m in r.modules if m.status in ('bad','warn') %}<li><b>{{m.title}}</b> ({{m.risk}}%): {{m.summary}}</li>{% else %}<li>No red flags were found.</li>{% endfor %}</ul>
<div style="display:flex;gap:8px;flex-wrap:wrap">{% for m in r.modules %}{% if m.kind!='info' %}<span class="badge {{m.status}}">{{m.title}}{% if m.risk is not none %} {{m.risk}}%{% endif %}</span>{% endif %}{% endfor %}</div></div>
{% if r.preview %}<div class="tp card" data-panel="ev" style="display:none"><div class="viewer"><img class="base" alt="Original" src="/img/{{r.id}}/original"><img class="over" alt="Heatmap overlay" src="" style="display:none"></div>
<div class="tabs"><button type="button" class="on" data-view="none">Original</button>{% for m in r.modules %}{% for im in m.images %}<button type="button" data-view="{{im}}">{{ {'ela':'ELA','noise':'Noise map','copymove':'Copy-move'}.get(im, im) }}</button>{% endfor %}{% endfor %}</div>
<label>Overlay strength</label><input type="range" min="0" max="100" value="65" data-opacity><small>ELA: regions that compress differently. Noise map: regions with different noise. Copy-move: green lines join cloned areas.</small></div>{% endif %}
<div class="tp" data-panel="mo" style="display:none">{% for m in r.modules %}<div class="mod"><span class="badge {{m.status}}">{{m.status|upper}}{% if m.risk is not none %} {{m.risk}}%{% endif %}</span> <b>{{m.title}}</b> <small>Reliability: {{m.reliability}}</small><p>{{m.summary}}</p>
{% if m.details %}<table>{% for k,v in m.details %}<tr><td>{{k}}</td><td>{{v}}</td></tr>{% endfor %}</table>{% endif %}</div>{% endfor %}</div>
<div class="tp" data-panel="me" style="display:none"><div class="grid2"><div class="card"><h3>File</h3><table><tr><td>Type and size</td><td>{{r.ftype}} {{r.width}}x{{r.height}}</td></tr><tr><td>SHA-256</td><td style="font-size:11px">{{r.sha256}}</td></tr><tr><td>MD5</td><td style="font-size:11px">{{r.md5}}</td></tr>
{% if r.meta and r.meta.lat is not none %}<tr><td>GPS (only visible to you)</td><td>{{r.meta.lat}}, {{r.meta.lon}} <a target="_blank" rel="noreferrer noopener" href="https://www.openstreetmap.org/?mlat={{r.meta.lat}}&amp;mlon={{r.meta.lon}}#map=15/{{r.meta.lat}}/{{r.meta.lon}}">View on map</a></td></tr>{% endif %}</table>
<h3 style="margin-top:14px">Reverse image search</h3><small>Your photo is never sent to third parties. Upload it yourself to:</small><br><a target="_blank" rel="noreferrer noopener" href="https://lens.google.com/">Google Lens</a> &middot; <a target="_blank" rel="noreferrer noopener" href="https://tineye.com/">TinEye</a> &middot; <a target="_blank" rel="noreferrer noopener" href="https://www.bing.com/visualsearch">Bing</a> &middot; <a target="_blank" rel="noreferrer noopener" href="https://yandex.com/images/">Yandex</a></div>
<div class="card"><h3>All EXIF tags</h3><table>{% for k,v in (r.meta.rows if r.meta else []) %}<tr><td>{{k}}</td><td>{{v}}</td></tr>{% else %}<tr><td>EXIF</td><td>Not found</td></tr>{% endfor %}</table></div></div></div>
<div class="tp card" data-panel="ac" style="display:none"><a class="btn" href="/report/{{r.id}}/pdf">Download PDF</a> <a class="btn l" href="/report/{{r.id}}/json">JSON</a> <a class="btn l" href="/report/{{r.id}}/custody">Chain of custody</a>
<form method="post" action="/report/{{r.id}}/delete" style="display:inline" data-confirm="Permanently delete this report and its images?">{{csrf}}<button class="btn r" type="submit">Delete now</button></form>
<p><small>Auto-deletes at {{r.expires}}. Report hash: {{r.report_hash[:24]}}... {{r.disclaimer}}</small></p></div></div>""",

'report.html': """{% extends 'base.html' %}{% block c %}<p><a href="/">&larr; Back to dashboard</a></p><div id="result">{% include 'partial.html' %}</div>{% endblock %}""",
'text.html': """{% extends 'base.html' %}{% block c %}<div class="card">{{body}}</div>{% endblock %}""",
'error.html': """{% extends 'base.html' %}{% block c %}<div class="card authbox" style="text-align:center"><h1>{{code}}</h1><p>{{message}}</p><a class="btn" href="/">Back to dashboard</a></div>{% endblock %}""",
}
app.jinja_loader = DictLoader(TPL)

def page(tpl, **kw): return render_template_string(TPL[tpl], **kw)

# ------------------------------------------------------------------ access control
def get_scan(sid):
    if not re.fullmatch(r'[0-9a-f]{16}', sid): abort(404)
    row = get_db().execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if row is None or not ((g.user and row['user_id'] == g.user['id']) or sid in session.get('mine', [])): abort(404)
    return row

def my_scans():
    db = get_db()
    if g.user: return db.execute("SELECT * FROM scans WHERE user_id=? ORDER BY created_at DESC", (g.user['id'],)).fetchall()
    ids = session.get('mine', [])
    return db.execute(f"SELECT * FROM scans WHERE id IN ({','.join('?' * len(ids))}) ORDER BY created_at DESC", ids).fetchall() if ids else []

def side_ctx():
    rows = my_scans(); c = Counter(x['verdict'] for x in rows)
    return dict(rows=rows, stats=dict(n=len(rows), auth=c['Authentic'], flag=c['Likely Edited'] + c['Likely AI-Generated'], inc=c['Inconclusive']))

def dash(error=None, code=200): return page('index.html', title="Dashboard - Forensix PRO", error=error, **side_ctx()), code

def run_upload(f):
    data = f.read()
    if not data: raise ValueError("The file is empty.")
    rep = analyze(data, f.filename or 'upload', g.user['id'] if g.user else None)
    audit(rep['id'], 'analyzed', f"sha256={rep['sha256']} verdict={rep['summary']['verdict']}")
    if not g.user: mine = session.get('mine', [])[-49:]; mine.append(rep['id']); session['mine'] = mine
    return rep

# ------------------------------------------------------------------ routes: dashboard & reports
@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':  # fallback when JavaScript is disabled
        if not rate_ok('ui:' + request.remote_addr, 100 if g.user else 30): return dash("Too many uploads. Please try again later.", 429)
        f = request.files.get('image')
        if not f or not f.filename: return redirect('/')
        try: return redirect(f"/report/{run_upload(f)['id']}")
        except Exception as e: log.info("analysis failed: %s", e); return dash(f"Analysis failed: {e}", 400)
    return dash()

@app.route('/ui/upload', methods=['POST'])
def ui_upload():
    if not rate_ok('ui:' + request.remote_addr, 100 if g.user else 30): return jsonify(error="Too many uploads. Please try again later."), 429
    out = []
    for f in request.files.getlist('image')[:10]:
        try: rep = run_upload(f); out.append(dict(id=rep['id'], name=rep['filename'], verdict=rep['summary']['verdict'], authenticity=rep['summary']['authenticity']))
        except Exception as e: log.info("analysis failed: %s", e); out.append(dict(name=f.filename or 'file', error=str(e) if isinstance(e, ValueError) or 'cannot identify' in str(e) else "Could not analyze this file."))
    return jsonify(results=out) if out else (jsonify(error="No file received."), 400)

@app.route('/ui/side')
def ui_side():
    c = side_ctx(); return jsonify(stats=page('stats.html', **c), recent=page('recent.html', **c))

@app.route('/report/<sid>')
def report(sid):
    r = json.loads(get_scan(sid)['report']); audit(sid, 'viewed'); return page('report.html', title="Report - Forensix PRO", r=r)

@app.route('/report/<sid>/partial')
def report_partial(sid):
    r = json.loads(get_scan(sid)['report']); audit(sid, 'viewed'); return page('partial.html', r=r)

@app.route('/img/<sid>/<name>')
def img(sid, name):
    get_scan(sid)
    if name not in ('original', 'ela', 'noise', 'copymove'): abort(404)
    return send_from_directory(os.path.join(SCANS, sid), name + '.jpg')

@app.route('/report/<sid>/json')
def rjson(sid):
    r = json.loads(get_scan(sid)['report']); audit(sid, 'exported_json'); return jsonify(r)

@app.route('/report/<sid>/pdf')
def rpdf(sid):
    if not HAS_PDF: abort(501, "PDF export is not available on this server.")
    r = json.loads(get_scan(sid)['report']); audit(sid, 'exported_pdf')
    return send_file(build_pdf(r), as_attachment=True, download_name=f"Forensix_{sid}.pdf", mimetype='application/pdf')

@app.route('/report/<sid>/delete', methods=['POST'])
def rdel(sid):
    get_scan(sid); purge_scans(get_db(), [sid]); session['mine'] = [x for x in session.get('mine', []) if x != sid]
    flash("The report and its images were permanently deleted.", "success"); return redirect('/')

@app.route('/report/<sid>/custody')
def custody(sid):
    get_scan(sid); rows, ok = verify_chain(sid)
    body = Markup("<h2>Chain of custody</h2><p>Hash-chain integrity: <b>{}</b></p><table>{}</table>").format(
        "VALID" if ok else "BROKEN", Markup("").join(Markup("<tr><td>{}</td><td>{} - {}<br><small>{}</small><br><small>{}...</small></td></tr>").format(r['ts'], r['actor'], r['action'], r['detail'], r['hash'][:20]) for r in rows))
    return page('text.html', title="Chain of custody", body=body)

# ------------------------------------------------------------------ compare & self-test
@app.route('/ui/compare', methods=['POST'])
def ui_compare():
    if not rate_ok('cmp:' + request.remote_addr, 60): return jsonify(error="Too many requests. Please try again later."), 429
    try:
        ims = []
        for k in ('a', 'b'):
            f = request.files.get(k)
            if not f: raise ValueError("Please choose both photos.")
            d = f.read()
            if detect_type(d) in ('unknown', 'pdf'): raise ValueError("Please choose image files (JPEG, PNG, WEBP...).")
            im = Image.open(BytesIO(d))
            if im.size[0] * im.size[1] > MAX_MP * 1e6: raise ValueError("Image is too large.")
            ims.append(im.convert('RGB'))
        hs = [{k: int(v, 16) for k, v in mod_phash(i)['details']} for i in ims]; ham = {k: bin(hs[0][k] ^ hs[1][k]).count('1') for k in hs[0]}; hm = sum(ham.values()) / 3
        a, b = [np.asarray(i.convert('L').resize((256, 256), Image.LANCZOS), np.float32) for i in ims]
        df = np.abs(a - b); ch = float((df > 35).mean() * 100); ys, xs = np.where(df > 50)
        region = f"x {xs.min()*100//256}-{xs.max()*100//256}%, y {ys.min()*100//256}-{ys.max()*100//256}%" if len(xs) > 40 else "none"
        ar = abs(ims[0].size[0] / ims[0].size[1] - ims[1].size[0] / ims[1].size[1]) > 0.05
        if hm <= 3 and ch < 1.5: v, same = "Same image (identical content)", True
        elif hm <= 12 and ch < 6: v, same = "Same photo, re-compressed or resized (minor change)", True
        elif hm <= 20: v, same = "Same base photo, but MODIFIED", False
        else: v, same = "Different images", False
        buf = BytesIO(); heat(df / 100).resize((512, 512)).save(buf, 'JPEG', quality=85)
        return jsonify(verdict=v, same=same, similarity=round(100 - hm / 64 * 100, 1), changed=round(ch, 1), ham=ham, region=region, diff="data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode(),
                       note="The aspect ratios differ (cropped or resized), so the difference map is less reliable." if ar else "Both images have the same aspect ratio.")
    except ValueError as e: return jsonify(error=str(e)), 400
    except Exception: log.exception("compare failed"); return jsonify(error="Could not compare these files."), 400

def synthetic():
    from PIL.PngImagePlugin import PngInfo
    rng = np.random.default_rng(7); im = Image.new('RGB', (640, 480), (120, 140, 160)); dr = ImageDraw.Draw(im)
    for i in range(180):
        x, y = int(rng.integers(0, 600)), int(rng.integers(0, 440)); col = tuple(int(v) for v in rng.integers(0, 255, 3))
        (dr.ellipse if i % 2 else dr.rectangle)([x, y, x + int(rng.integers(8, 40)), y + int(rng.integers(8, 40))], fill=col)
    a = np.clip(np.asarray(im.filter(ImageFilter.GaussianBlur(0.8))).astype(float) + rng.normal(0, 6, (480, 640, 3)), 0, 255).astype(np.uint8)
    def jpg(arr, q=92, **kw):
        b = BytesIO(); Image.fromarray(arr).save(b, 'JPEG', quality=q, **kw); return b.getvalue()
    ex = Image.Exif(); ex[271] = "Canon"; ex[272] = "EOS 5D"; ex[306] = "2024:01:01 10:00:00"
    cm = a.copy(); cm[50:150, 50:200] = cm[300:400, 350:500]; ex2 = Image.Exif(); ex2[305] = "Adobe Photoshop 25"; ex2[271] = "Canon"
    pi = PngInfo(); pi.add_text("parameters", "a cat, Negative prompt: blur, Steps: 20, Sampler: Euler, CFG scale: 7")
    b1 = BytesIO(); Image.fromarray(a).resize((512, 512)).save(b1, 'PNG', pnginfo=pi); b2 = BytesIO(); Image.fromarray(a).save(b2, 'PNG'); clean_j = jpg(a, exif=ex)
    return [("Untouched camera photo (JPEG with EXIF)", "clean.jpg", clean_j, "Authentic"), ("Cloned region (copy-move)", "clone.jpg", jpg(cm, exif=ex), "Likely Edited"),
            ("Photoshop software tag", "ps.jpg", jpg(a, 85, exif=ex2), "Likely Edited"), ("AI generator prompt in PNG metadata", "ai.png", b1.getvalue(), "Likely AI-Generated"),
            ("Metadata-stripped PNG (little evidence)", "plain.png", b2.getvalue(), "Inconclusive"), ("Renamed .png with hidden appended data", "fake.png", clean_j + b"SECRETPAYLOAD" * 20, "Inconclusive")]

@app.route('/selftest')
def selftest():
    if not rate_ok('st:' + request.remote_addr, 10): abort(429)
    rows, ok = [], 0
    for title, name, data, exp in synthetic():
        rep = analyze(data, name, None); got = rep['summary']['verdict']; p = got == exp; ok += p; purge_scans(get_db(), [rep['id']])
        rows.append(Markup("<tr><td>{}</td><td>{}</td><td>{} (tamper {}%, AI {}%)</td><td><span class='badge {}'>{}</span></td></tr>").format(title, exp, got, rep['summary']['tamper'], rep['summary']['ai'], 'ok' if p else 'bad', 'PASS' if p else 'FAIL'))
    body = Markup("<h2>Accuracy self-test: {}/{} passed</h2><p class='m'>This checks the tool against known test images that are generated on the fly. They are synthetic, so accuracy on real-world photos can be lower, "
                  "which is why the tool can answer 'Inconclusive' and labels each check with its reliability. No forensic tool is 100% accurate; have an expert verify critical evidence.</p>"
                  "<table><tr><th>Test</th><th>Expected</th><th>Result</th><th></th></tr>{}</table>").format(ok, len(rows), Markup("").join(rows))
    return page('text.html', title="Self-test", body=body)

# ------------------------------------------------------------------ routes: auth & account
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]{2,}$')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if g.user: return redirect('/')
    nxt, form, err = safe_next(request.values.get('next')), {}, None
    if request.method == 'POST':
        un, em, pw, pw2 = request.form.get('username', '').strip(), request.form.get('email', '').strip().lower(), request.form.get('password', ''), request.form.get('password2', '')
        form = dict(username=un, email=em)
        if not rate_ok('signup:' + request.remote_addr, 10): err = "Too many sign-up attempts. Please try again later."
        elif not re.fullmatch(r'[A-Za-z0-9_.\-]{3,30}', un): err = "Username must be 3-30 characters: letters, numbers, dot, dash or underscore."
        elif not EMAIL_RE.match(em) or len(em) > 120: err = "Please enter a valid email address."
        elif len(pw) < 8: err = "Password must be at least 8 characters."
        elif len(pw) > 128: err = "Password is too long (maximum 128 characters)."
        elif pw.lower() in (un.lower(), em): err = "Password must not be the same as your username or email."
        elif pw != pw2: err = "The two passwords do not match."
        else:
            try:
                db = get_db(); cur = db.execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)", (un, em, generate_password_hash(pw))); db.commit()
                start_session(cur.lastrowid); flash("Welcome to Forensix PRO! Your account is ready.", "success"); log.info("new user %s", un); return redirect(nxt)
            except sqlite3.IntegrityError: err = "That username or email is already registered. Try logging in instead."
    return page('auth.html', title="Sign up - Forensix PRO", mode='signup', error=err, form=form, next=nxt), (400 if err else 200)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if g.user: return redirect('/')
    nxt, form, err = safe_next(request.values.get('next')), {}, None
    if request.method == 'POST':
        un, pw = request.form.get('username', '').strip(), request.form.get('password', ''); form = dict(username=un)
        if not rate_ok('login:' + request.remote_addr, 20, 900) or not rate_ok('loginu:' + un.lower(), 10, 900): err = "Too many attempts. Please wait 15 minutes and try again."
        else:
            u = get_db().execute("SELECT * FROM users WHERE username=? OR email=?", (un, un)).fetchone()
            if u and check_password_hash(u['password_hash'], pw): start_session(u['id']); return redirect(nxt)
            err = "Incorrect username/email or password."
    return page('auth.html', title="Log in - Forensix PRO", mode='login', error=err, form=form, next=nxt), (400 if err else 200)

@app.route('/logout', methods=['POST'])
def logout():
    session.clear(); flash("You have been logged out.", "info"); return redirect('/')

@app.route('/account')
@login_required
def account(): return page('account.html', title="Account - Forensix PRO", key=session.pop('new_key', None), perr=None, derr=None)

@app.route('/account/password', methods=['POST'])
@login_required
def change_password():
    cur, new, new2 = request.form.get('current', ''), request.form.get('new', ''), request.form.get('new2', ''); err = None
    if not check_password_hash(g.user['password_hash'], cur): err = "Your current password is incorrect."
    elif len(new) < 8: err = "New password must be at least 8 characters."
    elif len(new) > 128: err = "New password is too long (maximum 128 characters)."
    elif new != new2: err = "The new passwords do not match."
    if err: return page('account.html', title="Account - Forensix PRO", key=None, perr=err, derr=None), 400
    db = get_db(); db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), g.user['id'])); db.commit()
    flash("Your password was updated.", "success"); return redirect('/account')

@app.route('/account/apikey', methods=['POST'])
@login_required
def apikey():
    key = 'fx_' + secrets.token_urlsafe(24); db = get_db(); db.execute("UPDATE users SET api_key_hash=? WHERE id=?", (hashlib.sha256(key.encode()).hexdigest(), g.user['id'])); db.commit()
    return page('account.html', title="Account - Forensix PRO", key=key, perr=None, derr=None)

@app.route('/account/delete', methods=['POST'])
@login_required
def delete_account():
    if not check_password_hash(g.user['password_hash'], request.form.get('password', '')):
        return page('account.html', title="Account - Forensix PRO", key=None, perr=None, derr="Incorrect password. Your account was not deleted."), 400
    db = get_db(); purge_scans(db, [r['id'] for r in db.execute("SELECT id FROM scans WHERE user_id=?", (g.user['id'],)).fetchall()])
    db.execute("DELETE FROM users WHERE id=?", (g.user['id'],)); db.commit(); session.clear(); flash("Your account and all of its data were deleted.", "info"); return redirect('/')

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    k = request.headers.get('X-API-Key', ''); u = get_db().execute("SELECT * FROM users WHERE api_key_hash=?", (hashlib.sha256(k.encode()).hexdigest(),)).fetchone() if k else None
    if not u: return jsonify(error="A valid X-API-Key header is required."), 401
    if not rate_ok('api:' + str(u['id']), 300): return jsonify(error="Rate limit exceeded (300 requests per hour)."), 429
    f = request.files.get('image')
    if not f: return jsonify(error="Send the file as multipart form field 'image'."), 400
    g.user = u
    try: return jsonify(run_upload(f))
    except Exception as e: return jsonify(error=str(e) if isinstance(e, ValueError) else "Could not analyze this file."), 400

@app.route('/privacy')
def privacy():
    body = Markup(f"""<h2>Privacy</h2><ul><li>Your original upload is analyzed in memory and is never saved on the server.</li><li>Heatmaps and the report are deleted automatically after {RETENTION_H:g} hours, or immediately when you press "Delete now".</li>
    <li>Your photos are never used to train AI models. There is no public gallery or search index.</li><li>Only you (your account, or your browser session if you are not logged in) can open your reports. GPS data is shown only to you.</li>
    <li>Your photo is never sent to third-party services. Reverse image search is done by you on the sites linked in the report.</li><li>This tool does not identify people. Faces are only counted for tamper checks.</li>
    <li>The chain-of-custody log stores only hashes, times and actions, and is deleted together with the report.</li></ul>""")
    return page('text.html', title="Privacy - Forensix PRO", body=body)

@app.route('/healthz')
def healthz():
    try: get_db().execute("SELECT 1").fetchone(); return jsonify(status="ok", version=VERSION)
    except Exception: return jsonify(status="error"), 500

# ------------------------------------------------------------------ errors
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(501)
@app.errorhandler(500)
def handle_error(e):
    code = getattr(e, 'code', 500)
    msg = {404: "That page or report was not found. Reports are deleted after {:g} hours.".format(RETENTION_H), 413: f"That file is too large (maximum {MAX_MB} MB).", 429: "Too many requests. Please try again later."}.get(code) or (getattr(e, 'description', None) if code in (400, 501) else "Something went wrong on our side. Please try again.")
    if code == 500: log.exception("server error")
    if wants_json(): return jsonify(error=msg), code
    try: return page('error.html', title="Error - Forensix PRO", code=code, message=msg), code
    except Exception: return msg, code

# ------------------------------------------------------------------ startup
init_db()
threading.Thread(target=cleanup_loop, daemon=True).start()

if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == 'reset-password':
        import getpass
        db = connect(); u = db.execute("SELECT id FROM users WHERE username=?", (sys.argv[2],)).fetchone()
        if not u: sys.exit("No such user.")
        pw = getpass.getpass("New password (min 8 chars): ")
        if len(pw) < 8: sys.exit("Password too short.")
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(pw), u['id'])); db.commit(); sys.exit("Password updated.")
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', 5000)), debug=False)
