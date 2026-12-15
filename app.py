"""SUPPLIER360 backend: Flask API + SQLite. Every assessment and risk result is kept forever."""
import os, re, sys, csv, io, json, time, sqlite3, secrets, datetime as dt, tempfile
from contextlib import closing
from functools import wraps
import jwt
from flask import Flask, request, jsonify, g, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get('DB_PATH', os.path.join(BASE, 'data', 'supplier360.db'))
VERSION = '1.2'
UPLOAD_DIR = os.environ.get('UPLOAD_DIR', os.path.join(os.path.dirname(DB), 'uploads'))
MAX_UPLOAD_MB = 5
FILE_MAGIC = {'.pdf': b'%PDF', '.jpg': b'\xff\xd8\xff', '.jpeg': b'\xff\xd8\xff', '.png': b'\x89PNG'}
DOC_CATEGORIES = None  # set below, after MANDATORY
REQUIRE_LOGIN = os.environ.get('REQUIRE_LOGIN', '0') == '1'  # 0 = open mode for personal/local use; 1 = sign-in required (use for any online deployment)
_failed_logins = {}  # (ip, email) -> (count, first_failure_time)
LOGIN_MAX_FAILS, LOGIN_WINDOW_S = 5, 300
BACKUP_DIR = os.environ.get('BACKUP_DIR', os.path.join(os.path.dirname(DB), 'backups'))
BACKUP_RETENTION_DAYS = int(os.environ.get('BACKUP_RETENTION_DAYS', '30'))
_last_backup_day = None
MANDATORY = ['GST Certificate', 'Business Registration', 'Business Licence',
             'ISO Certification', 'Quality Certification', 'Financial Statements']
DEFAULT_W = {'doc': 30, 'quality': 25, 'delivery': 20, 'compliance': 15, 'financial': 10}
DEFAULT_T = {'low': 30, 'medium': 60}
GST_RE = re.compile(r'^\d{2}[A-Z]{5}\d{4}[A-Z][A-Z\d]Z[A-Z\d]$')
DOC_CATEGORIES = MANDATORY + ['Other']

app = Flask(__name__, static_folder=os.path.join(BASE, '..', 'frontend'), static_url_path='')
app.config['MAX_CONTENT_LENGTH'] = (MAX_UPLOAD_MB + 1) * 1024 * 1024
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0  # always serve the latest front-end after an update

SCHEMA = """
create table if not exists users(id integer primary key, email text unique not null, name text, password_hash text not null, role text not null, active integer default 1, created text);
create table if not exists suppliers(id integer primary key, code text unique, name text not null, reg_no text unique not null, gst_no text unique not null, category text not null, city text, state text, contact text, email text, phone text, reg_valid integer default 1, status text default 'Pending', demo integer default 0, created text, updated text);
create table if not exists documents(id integer primary key, supplier_id integer not null references suppliers(id), category text not null, status text default 'Pending Verification', expiry text, uploaded text, verified_by text, verified_at text, filename text, stored_name text);
create table if not exists assessments(id integer primary key, supplier_id integer not null references suppliers(id), assessed_on text, quality_rating real, complaints integer, defect_pct real, on_time_pct real, delayed_orders integer, fin_rating real, compliance_pct real, remarks text, created_by text, created text);
create table if not exists risk_results(id integer primary key, supplier_id integer not null references suppliers(id), assessment_id integer, score real, level text, flags text, factors text, positives text, negatives text, weights text, version text, created text);
create table if not exists audit_logs(id integer primary key, user_email text, action text, detail text, created text);
create table if not exists settings(key text primary key, value text);
create table if not exists inquiries(id integer primary key, name text, email text, created text);
create index if not exists ix_doc_sup on documents(supplier_id);
create index if not exists ix_ass_sup on assessments(supplier_id);
create index if not exists ix_risk_sup on risk_results(supplier_id);
"""

def now(): return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
def err(m, c=400): return jsonify(error=m), c

def create_database_backup(force=False):
    global _last_backup_day
    if DB == ':memory:' or not os.path.isfile(DB): return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    day = dt.datetime.now(dt.timezone.utc).date().isoformat()
    target = os.path.join(BACKUP_DIR, f'supplier360-{day}.db')
    if not force and os.path.exists(target): _last_backup_day = day; return target
    fd, temp_path = tempfile.mkstemp(prefix='.supplier360-', suffix='.tmp', dir=BACKUP_DIR); os.close(fd)
    try:
        with closing(sqlite3.connect(DB, timeout=30)) as source, closing(sqlite3.connect(temp_path)) as dest:
            source.execute('pragma busy_timeout=30000'); source.backup(dest)
        os.replace(temp_path, target)
        cutoff = dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=BACKUP_RETENTION_DAYS)
        for name in os.listdir(BACKUP_DIR):
            match = re.fullmatch(r'supplier360-(\d{4}-\d{2}-\d{2})\.db', name)
            if match:
                try:
                    if dt.date.fromisoformat(match.group(1)) < cutoff: os.remove(os.path.join(BACKUP_DIR, name))
                except (ValueError, OSError): pass
        _last_backup_day = day; return target
    finally:
        if os.path.exists(temp_path): os.remove(temp_path)

@app.before_request
def automatic_daily_backup():
    global _last_backup_day
    if request.path.startswith('/api/') and _last_backup_day != dt.datetime.now(dt.timezone.utc).date().isoformat():
        try: create_database_backup()
        except Exception: app.logger.exception('Automatic database backup failed')

@app.after_request
def security_headers(r):
    r.headers.setdefault('X-Content-Type-Options', 'nosniff')
    r.headers.setdefault('X-Frame-Options', 'DENY')
    r.headers.setdefault('Referrer-Policy', 'same-origin')
    if request.path.startswith('/api/'): r.headers['Cache-Control'] = 'no-store'
    return r

@app.errorhandler(HTTPException)
def http_error(e):
    if request.path.startswith('/api/'):
        msg = {404: 'Not found.', 405: 'Method not allowed.', 413: f'File is too large (limit {MAX_UPLOAD_MB} MB).'}.get(e.code, e.description)
        return err(msg, e.code)
    return e

@app.errorhandler(Exception)
def unexpected(e):
    app.logger.exception('Unhandled error')
    return err('Something went wrong on the server. Please try again.', 500)

def conn():
    if 'db' not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
        g.db.execute('pragma foreign_keys=on')
    return g.db
@app.teardown_appcontext
def _close(_):
    d = g.pop('db', None)
    if d: d.close()
def q(sql, *a): return [dict(r) for r in conn().execute(sql, a).fetchall()]
def q1(sql, *a):
    r = q(sql, *a); return r[0] if r else None
def ex(sql, *a):
    c = conn().execute(sql, a); conn().commit(); return c.lastrowid
def audit(action, detail=''):
    who = g.user['email'] if 'user' in g else 'system'
    ex('insert into audit_logs(user_email,action,detail,created) values(?,?,?,?)', who, action, detail, now())
def setting(k, default): 
    r = q1('select value from settings where key=?', k); return json.loads(r['value']) if r else default

def secret():
    s = os.environ.get('SECRET_KEY')
    if s: return s
    p = os.path.join(os.path.dirname(DB), '.secret')
    if not os.path.exists(p):
        with open(p, 'w') as fh: fh.write(secrets.token_hex(32))
    with open(p) as fh: return fh.read().strip()

def auth(*roles):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            if not REQUIRE_LOGIN:  # open mode: everyone acts as the built-in administrator
                g.user = q1("select * from users where role='admin' and active=1 order by id")
                return f(*a, **k)
            hdr = request.headers.get('Authorization', '')
            if not hdr.startswith('Bearer '): return err('Please sign in again.', 401)
            try: tok = jwt.decode(hdr[7:], secret(), algorithms=['HS256'])
            except Exception: return err('Please sign in again.', 401)
            u = q1('select * from users where id=?', int(tok['sub']))
            if not u or not u['active']: return err('Account is inactive.', 401)
            if roles and u['role'] not in roles: return err('You do not have permission for this action.', 403)
            g.user = u; return f(*a, **k)
        return w
    return deco

# ---------------------------------------------------------------- risk engine
def clamp(x, lo=0, hi=100): return max(lo, min(hi, x))

def compute(reg_valid, docs, a, weights=None, thr=None, today=None):
    """Pure function: returns score 0-100 (higher = riskier), level, flags and plain-language reasons."""
    w = weights or DEFAULT_W; thr = thr or DEFAULT_T
    today = today or dt.date.today().isoformat()
    flags, pos, neg, verified = [], [], [], 0
    for cat in MANDATORY:
        ds = [d for d in docs if d['category'] == cat]
        if not ds: flags.append(f'Missing mandatory document: {cat}'); continue
        d = ds[-1]
        if d.get('expiry') and d['expiry'] < today: flags.append(f'Expired mandatory document: {cat}')
        elif d['status'] == 'Verified': verified += 1
        else: neg.append(f'{cat} is {d["status"].lower()}')
    if not reg_valid: flags.append('Business registration is marked invalid')
    f = {
        'doc': (1 - verified / len(MANDATORY)) * 100,
        'quality': clamp((5 - a['quality_rating']) / 4 * 50 + min(a['defect_pct'] * 10, 100) * .3 + min(a['complaints'] * 10, 100) * .2),
        'delivery': clamp((100 - a['on_time_pct']) * .7 + min(a['delayed_orders'] * 5, 100) * .3),
        'compliance': clamp(100 - a['compliance_pct']),
        'financial': clamp((5 - a['fin_rating']) / 4 * 100)}
    f = {'doc': f['doc'], 'quality': f['quality'], 'delivery': f['delivery'], 'compliance': f['compliance'], 'financial': f['financial']}
    key = {'doc': 'doc', 'quality': 'quality', 'delivery': 'delivery', 'compliance': 'compliance', 'financial': 'financial'}
    score = sum(f[k] * w[key[k]] / 100 for k in f)
    if a['complaints'] >= 5: score += 10; neg.append(f'{a["complaints"]} quality complaints (repeated), +10 risk points')
    if a['on_time_pct'] < 70: score += 10; neg.append(f'On-time delivery only {a["on_time_pct"]:g}%, +10 risk points')
    score = round(clamp(score), 1)
    level = 'LOW' if score <= thr['low'] else 'MEDIUM' if score <= thr['medium'] else 'HIGH'
    if flags: level = 'HIGH'  # a critical flag is never hidden by a good average
    if verified == len(MANDATORY): pos.append('All mandatory documents verified and in date')
    if a['quality_rating'] >= 4: pos.append(f'Strong quality rating ({a["quality_rating"]:g}/5)')
    elif a['quality_rating'] <= 2: neg.append(f'Weak quality rating ({a["quality_rating"]:g}/5)')
    if a['defect_pct'] <= 2: pos.append(f'Low defect rate ({a["defect_pct"]:g}%)')
    elif a['defect_pct'] >= 5: neg.append(f'High defect rate ({a["defect_pct"]:g}%)')
    if a['on_time_pct'] >= 95: pos.append(f'Reliable delivery ({a["on_time_pct"]:g}% on time)')
    elif a['on_time_pct'] < 85: neg.append(f'Late deliveries ({a["on_time_pct"]:g}% on time)')
    if a['compliance_pct'] >= 90: pos.append(f'High compliance ({a["compliance_pct"]:g}%)')
    elif a['compliance_pct'] < 70: neg.append(f'Low compliance ({a["compliance_pct"]:g}%)')
    if a['fin_rating'] >= 4: pos.append('Financially stable')
    elif a['fin_rating'] <= 2: neg.append('Financial stability is a concern')
    return dict(score=score, level=level, flags=flags, positives=pos, negatives=neg, factors={k: round(v, 1) for k, v in f.items()})

def store_risk(sid, aid, when=None):
    s = q1('select * from suppliers where id=?', sid)
    a = q1('select * from assessments where id=?', aid)
    docs = q('select * from documents where supplier_id=? order by id', sid)
    w = setting('weights', DEFAULT_W)
    r = compute(s['reg_valid'], docs, a, w, setting('thresholds', DEFAULT_T))
    rid = ex('insert into risk_results(supplier_id,assessment_id,score,level,flags,factors,positives,negatives,weights,version,created) values(?,?,?,?,?,?,?,?,?,?,?)',
             sid, aid, r['score'], r['level'], json.dumps(r['flags']), json.dumps(r['factors']), json.dumps(r['positives']), json.dumps(r['negatives']), json.dumps(w), VERSION, when or now())
    return q1('select * from risk_results where id=?', rid)

def pack(r):
    if not r: return None
    for k in ('flags', 'factors', 'positives', 'negatives', 'weights'): r[k] = json.loads(r[k])
    return r

LATEST = 'select r.* from risk_results r where r.id=(select max(id) from risk_results where supplier_id=r.supplier_id)'

# ---------------------------------------------------------------- auth + users
@app.post('/api/auth/login')
def login():
    d = request.get_json(silent=True) or {}
    email = str(d.get('email', '')).lower().strip(); key = (request.remote_addr, email); n, first = _failed_logins.get(key, (0, 0))
    if n >= LOGIN_MAX_FAILS and time.time() - first < LOGIN_WINDOW_S: return err('Too many failed sign-in attempts. Please wait a few minutes and try again.', 429)
    if time.time() - first >= LOGIN_WINDOW_S: n = 0
    u = q1('select * from users where email=?', email)
    if not u or not check_password_hash(u['password_hash'], str(d.get('password', ''))):
        _failed_logins[key] = (n + 1, first if n else time.time()); return err('Email or password is incorrect.', 401)
    _failed_logins.pop(key, None)
    if not u['active']: return err('This account is inactive. Contact an administrator.', 403)
    tok = jwt.encode({'sub': str(u['id']), 'exp': dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)}, secret(), algorithm='HS256')
    g.user = u; audit('login')
    return jsonify(token=tok, user={'id': u['id'], 'name': u['name'], 'email': u['email'], 'role': u['role']})

@app.get('/api/auth/me')
@auth()
def me(): return jsonify(id=g.user['id'], name=g.user['name'], email=g.user['email'], role=g.user['role'])

@app.post('/api/auth/logout')
@auth()
def logout(): audit('logout'); return jsonify(ok=True)

@app.put('/api/auth/password')
@auth()
def change_password():
    d = request.get_json(silent=True) or {}
    if not check_password_hash(g.user['password_hash'], str(d.get('current', ''))): return err('Current password is incorrect.', 400)
    new = str(d.get('new', ''))
    if len(new) < 8: return err('New password must be at least 8 characters.')
    ex('update users set password_hash=? where id=?', generate_password_hash(new), g.user['id'])
    audit('password_changed'); return jsonify(ok=True)

@app.post('/api/contact')
def contact():
    d = request.get_json(silent=True) or {}
    name, email = str(d.get('name', '')).strip()[:100], str(d.get('email', '')).strip()[:150]
    if not name or not re.match(r'^\S+@\S+\.\S+$', email): return err('Please enter your name and a valid email address.')
    ex('insert into inquiries(name,email,created) values(?,?,?)', name, email, now()); return jsonify(ok=True), 201

@app.get('/api/inquiries')
@auth('admin')
def inquiries(): return jsonify(q('select * from inquiries order by id desc limit 50'))

@app.get('/api/users')
@auth('admin')
def users(): return jsonify(q('select id,email,name,role,active,created from users order by id'))

@app.post('/api/users')
@auth('admin')
def add_user():
    d = request.get_json(silent=True) or {}
    if not re.match(r'^\S+@\S+\.\S+$', d.get('email', '')) or len(d.get('password', '')) < 8: return err('Valid email and a password of 8+ characters are required.')
    if d.get('role') not in ('admin', 'manager'): return err('Role must be admin or manager.')
    try: uid = ex('insert into users(email,name,password_hash,role,created) values(?,?,?,?,?)', d['email'].lower(), d.get('name', ''), generate_password_hash(d['password']), d['role'], now())
    except sqlite3.IntegrityError: return err('A user with this email already exists.', 409)
    audit('user_created', d['email']); return jsonify(id=uid), 201

@app.put('/api/users/<int:uid>/active')
@auth('admin')
def toggle_user(uid):
    if uid == g.user['id']: return err('You cannot deactivate your own account.')
    ex('update users set active=? where id=?', 1 if (request.get_json(silent=True) or {}).get('active') else 0, uid)
    audit('user_active_changed', str(uid)); return jsonify(ok=True)

# ---------------------------------------------------------------- suppliers
FIELDS = ['name', 'reg_no', 'gst_no', 'category', 'city', 'state', 'contact', 'email', 'phone']

def clean_supplier(d):
    d = {k: str(d.get(k, '') or '').strip() for k in FIELDS}
    d['gst_no'] = d['gst_no'].upper()
    for k in ('name', 'reg_no', 'gst_no', 'category'):
        if not d[k]: return None, f'{k.replace("_", " ").title()} is required.'
    if not GST_RE.match(d['gst_no']): return None, 'GST number must be 15 characters, like 29ABCDE1234F1Z5.'
    if d['email'] and not re.match(r'^\S+@\S+\.\S+$', d['email']): return None, 'Contact email is not valid.'
    return d, None

@app.get('/api/suppliers')
@auth()
def suppliers():
    rows = q(f'select s.*, r.score, r.level from suppliers s left join ({LATEST}) r on r.supplier_id=s.id order by s.id desc')
    t = request.args.get('q', '').lower()
    for k, col in (('status', 'status'), ('level', 'level'), ('category', 'category')):
        v = request.args.get(k)
        if v: rows = [r for r in rows if r[col] == v]
    if t: rows = [r for r in rows if t in (r['name'] + r['code'] + (r['city'] or '')).lower()]
    return jsonify(rows)

@app.post('/api/suppliers')
@auth('manager', 'admin')
def add_supplier():
    d, e = clean_supplier(request.get_json(silent=True) or {})
    if e: return err(e)
    try:
        sid = ex('insert into suppliers(name,reg_no,gst_no,category,city,state,contact,email,phone,created,updated) values(?,?,?,?,?,?,?,?,?,?,?)', *[d[k] for k in FIELDS], now(), now())
    except sqlite3.IntegrityError: return err('A supplier with this registration or GST number already exists.', 409)
    ex('update suppliers set code=? where id=?', 'SUP-%04d' % sid, sid)
    audit('supplier_created', d['name']); return jsonify(id=sid, code='SUP-%04d' % sid), 201

@app.get('/api/suppliers/<int:sid>')
@auth()
def supplier(sid):
    s = q1('select * from suppliers where id=?', sid)
    if not s: return err('Supplier not found.', 404)
    return jsonify(supplier=s, documents=q('select * from documents where supplier_id=? order by id', sid),
                   history=[pack(r) | {'assessment': q1('select * from assessments where id=?', r['assessment_id'])} for r in q('select * from risk_results where supplier_id=? order by id desc', sid)],
                   approvals=q("select user_email, action, detail, created from audit_logs where action in ('supplier_approve','supplier_reject','supplier_request-documents') and detail like ? order by id desc", f'{sid}:%'),
                   mandatory=MANDATORY)

@app.put('/api/suppliers/<int:sid>')
@auth('manager', 'admin')
def edit_supplier(sid):
    if not q1('select id from suppliers where id=?', sid): return err('Supplier not found.', 404)
    body = request.get_json(silent=True) or {}
    d, e = clean_supplier(body)
    if e: return err(e)
    try: ex('update suppliers set name=?,reg_no=?,gst_no=?,category=?,city=?,state=?,contact=?,email=?,phone=?,reg_valid=?,updated=? where id=?', *[d[k] for k in FIELDS], 0 if body.get('reg_valid') is False else 1, now(), sid)
    except sqlite3.IntegrityError: return err('Another supplier already uses this registration or GST number.', 409)
    audit('supplier_updated', str(sid)); return jsonify(ok=True)

# ---------------------------------------------------------------- documents
def save_upload(file):
    """Validate (extension, size, real file signature) and store an uploaded document; returns (stored_name, original_name)."""
    orig = os.path.basename(file.filename or '')
    ext = os.path.splitext(orig)[1].lower()
    if ext not in FILE_MAGIC: raise ValueError('Only PDF, JPG and PNG files are accepted.')
    head = file.stream.read(8); file.stream.seek(0)
    if not head.startswith(FILE_MAGIC[ext]): raise ValueError('The file content does not match its type. Upload a genuine PDF, JPG or PNG.')
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    stored = secrets.token_hex(16) + ext
    file.save(os.path.join(UPLOAD_DIR, stored))
    return stored, orig[:150]

@app.post('/api/documents/<int:sid>')
@auth('manager', 'admin')
def add_doc(sid):
    d = request.form if request.files else (request.get_json(silent=True) or {})
    if not q1('select id from suppliers where id=?', sid): return err('Supplier not found.', 404)
    if d.get('category') not in DOC_CATEGORIES: return err('Choose a valid document category.')
    exp = d.get('expiry') or None
    if exp:
        try: dt.date.fromisoformat(exp)
        except ValueError: return err('Expiry must be a date (YYYY-MM-DD).')
    stored = orig = None
    if request.files.get('file'):
        try: stored, orig = save_upload(request.files['file'])
        except ValueError as e: return err(str(e))
    ex('insert into documents(supplier_id,category,expiry,uploaded,filename,stored_name) values(?,?,?,?,?,?)', sid, d['category'], exp, now(), orig, stored)
    audit('document_added', f'{sid}: {d["category"]}' + (f' ({orig})' if orig else '')); return jsonify(ok=True), 201

@app.get('/api/documents/<int:did>/file')
@auth()
def doc_file(did):
    r = q1('select * from documents where id=?', did)
    if not r or not r.get('stored_name'): return err('No file was uploaded for this document.', 404)
    path = os.path.join(UPLOAD_DIR, os.path.basename(r['stored_name']))
    if not os.path.isfile(path): return err('The stored file is missing from the server.', 404)
    return send_file(path, as_attachment=True, download_name=r['filename'] or r['stored_name'])

@app.put('/api/documents/<int:did>/verify')
@auth('manager', 'admin')
def verify_doc(did):
    st = (request.get_json(silent=True) or {}).get('status')
    if st not in ('Verified', 'Rejected', 'Pending Verification'): return err('Invalid status.')
    if not q1('select id from documents where id=?', did): return err('Document not found.', 404)
    ex('update documents set status=?, verified_by=?, verified_at=? where id=?', st, g.user['email'], now(), did)
    audit('document_' + st.lower().split()[0], str(did)); return jsonify(ok=True)

# ---------------------------------------------------------------- assessments + risk
def num(d, k, lo, hi):
    try: v = float(d.get(k))
    except (TypeError, ValueError): raise ValueError(f'{k.replace("_", " ").capitalize()} must be a number.')
    if not lo <= v <= hi: raise ValueError(f'{k.replace("_", " ").capitalize()} must be between {lo} and {hi}.')
    return v

@app.post('/api/assessments')
@auth('manager', 'admin')
def add_assessment():
    d = request.get_json(silent=True) or {}
    if not q1('select id from suppliers where id=?', d.get('supplier_id')): return err('Supplier not found.', 404)
    try:
        v = [num(d, 'quality_rating', 1, 5), int(num(d, 'complaints', 0, 1000)), num(d, 'defect_pct', 0, 100), num(d, 'on_time_pct', 0, 100),
             int(num(d, 'delayed_orders', 0, 100000)), num(d, 'fin_rating', 1, 5), num(d, 'compliance_pct', 0, 100)]
    except ValueError as e: return err(str(e))
    on = d.get('assessed_on') or dt.date.today().isoformat()
    aid = ex('insert into assessments(supplier_id,assessed_on,quality_rating,complaints,defect_pct,on_time_pct,delayed_orders,fin_rating,compliance_pct,remarks,created_by,created) values(?,?,?,?,?,?,?,?,?,?,?,?)',
             d['supplier_id'], on, *v, str(d.get('remarks', ''))[:500], g.user['email'], now())
    r = pack(store_risk(d['supplier_id'], aid))
    audit('risk_assessed', f'{d["supplier_id"]}: {r["score"]} {r["level"]}'); return jsonify(r), 201

@app.post('/api/risk/assess/<int:sid>')
@auth('manager', 'admin')
def rerun(sid):
    a = q1('select * from assessments where supplier_id=? order by id desc', sid)
    if not a: return err('Record a performance assessment first.', 409)
    r = pack(store_risk(sid, a['id'])); audit('risk_rerun', f'{sid}: {r["score"]} {r["level"]}'); return jsonify(r)

@app.get('/api/risk/<int:sid>')
@auth()
def risk(sid): return jsonify([pack(r) for r in q('select * from risk_results where supplier_id=? order by id desc', sid)])

@app.post('/api/approvals/<int:sid>/<action>')
@auth('manager', 'admin')
def approval(sid, action):
    if action not in ('approve', 'reject', 'request-documents'): return err('Unknown action.', 404)
    if not q1('select id from suppliers where id=?', sid): return err('Supplier not found.', 404)
    last = q1('select * from risk_results where supplier_id=? order by id desc', sid)
    if action == 'approve':
        if not last: return err('Run a risk assessment before approving.', 409)
        if last['level'] == 'HIGH': return err('Cannot approve: latest assessment is HIGH risk. Resolve the flags and reassess.', 409)
    st = {'approve': 'Approved', 'reject': 'Rejected', 'request-documents': 'Documents requested'}[action]
    ex('update suppliers set status=?, updated=? where id=?', st, now(), sid)
    audit('supplier_' + action, f'{sid}: {(request.get_json(silent=True) or {}).get("note", "")}'); return jsonify(status=st)

@app.get('/api/compare')
@auth()
def compare():
    try: ids = [int(x) for x in request.args.get('ids', '').split(',') if x][:4]
    except ValueError: return err('Invalid supplier list.')
    if len(ids) < 2: return err('Choose at least two suppliers to compare.')
    out = []
    for sid in ids:
        s = q1('select id,code,name,category,city,state,status from suppliers where id=?', sid)
        if not s: return err(f'Supplier {sid} not found.', 404)
        r = q1('select * from risk_results where supplier_id=? order by id desc', sid)
        a = q1('select * from assessments where id=?', r['assessment_id']) if r else None
        out.append(dict(supplier=s, risk=pack(r), assessment=a))
    return jsonify(out)

# ---------------------------------------------------------------- dashboard, settings, audit, export
@app.get('/api/dashboard/summary')
@auth()
def dashboard():
    sup = q(f'select s.status, r.level, r.score from suppliers s left join ({LATEST}) r on r.supplier_id=s.id')
    cnt = lambda k, v: sum(1 for s in sup if s[k] == v)
    scored = [s['score'] for s in sup if s['score'] is not None]
    soon = (dt.date.today() + dt.timedelta(days=30)).isoformat()
    return jsonify(total=len(sup), avg_score=round(sum(scored) / len(scored), 1) if scored else None,
        levels={l: cnt('level', l) for l in ('LOW', 'MEDIUM', 'HIGH')}, unassessed=sum(1 for s in sup if s['level'] is None),
        statuses={s: cnt('status', s) for s in ('Pending', 'Approved', 'Rejected', 'Documents requested')},
        expiring=q('select d.category,d.expiry,s.name,s.id supplier_id from documents d join suppliers s on s.id=d.supplier_id where d.expiry is not null and d.expiry<=? and d.id=(select max(id) from documents where supplier_id=d.supplier_id and category=d.category) order by d.expiry limit 10', soon),
        trend=q('select substr(created,1,10) day, round(avg(score),1) avg_score, count(*) n from risk_results group by day order by day desc limit 12')[::-1])

@app.get('/api/settings')
@auth()
def get_settings(): return jsonify(weights=setting('weights', DEFAULT_W), thresholds=setting('thresholds', DEFAULT_T), version=VERSION)

@app.put('/api/settings')
@auth('admin')
def put_settings():
    d = request.get_json(silent=True) or {}
    w, t = d.get('weights', {}), d.get('thresholds', {})
    try: w = {k: float(w[k]) for k in DEFAULT_W}; t = {'low': float(t['low']), 'medium': float(t['medium'])}
    except (KeyError, TypeError, ValueError): return err('Provide all five weights and both thresholds.')
    if abs(sum(w.values()) - 100) > .01 or min(w.values()) < 0: return err('Weights must be non-negative and total exactly 100.')
    if not 0 < t['low'] < t['medium'] < 100: return err('Thresholds must satisfy 0 < low < medium < 100.')
    ex('insert or replace into settings values(?,?)', 'weights', json.dumps(w)); ex('insert or replace into settings values(?,?)', 'thresholds', json.dumps(t))
    audit('settings_changed', json.dumps(d)); return jsonify(ok=True)

@app.get('/api/audit')
@auth('admin')
def audit_log(): return jsonify(q('select * from audit_logs order by id desc limit 200'))

@app.get('/api/reports/history.csv')
@auth()
def history_csv():
    rows = q('select s.code,s.name,a.assessed_on,a.quality_rating,a.complaints,a.defect_pct,a.on_time_pct,a.delayed_orders,a.fin_rating,a.compliance_pct,r.score,r.level,r.flags from risk_results r join suppliers s on s.id=r.supplier_id left join assessments a on a.id=r.assessment_id order by s.code,r.id')
    o = io.StringIO(); w = csv.writer(o); w.writerow(['code', 'supplier', 'assessed_on', 'quality', 'complaints', 'defect_pct', 'on_time_pct', 'delayed', 'financial', 'compliance_pct', 'score', 'level', 'flags'])
    safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in '=+-@' else v  # stop spreadsheet formula injection
    for r in rows: w.writerow([safe(v) for v in r.values()])
    return o.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename=supplier360-history.csv'}

@app.get('/api/admin/backup-status')
@auth('admin')
def backup_status():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    files = sorted([n for n in os.listdir(BACKUP_DIR) if re.fullmatch(r'supplier360-\d{4}-\d{2}-\d{2}\.db', n)], reverse=True)
    return jsonify(enabled=True, location=BACKUP_DIR, retention_days=BACKUP_RETENTION_DAYS, latest=files[0] if files else None, count=len(files), files=files[:10])

@app.post('/api/admin/backup')
@auth('admin')
def manual_backup():
    try:
        path = create_database_backup(force=True)
        if not path: return err('A file-backed SQLite database is required for backups.', 409)
        audit('database_backup_created', os.path.basename(path))
        return jsonify(ok=True, filename=os.path.basename(path))
    except Exception:
        app.logger.exception('Manual database backup failed'); return err('Backup could not be created. Check server logs and disk permissions.', 500)

@app.get('/api/admin/backup/download')
@auth('admin')
def download_backup():
    path = create_database_backup()
    if not path or not os.path.isfile(path): return err('No backup is available yet.', 404)
    return send_file(path, as_attachment=True, download_name=os.path.basename(path), mimetype='application/vnd.sqlite3')

@app.get('/api/config')
def config(): return jsonify(login_required=REQUIRE_LOGIN)

@app.get('/api/health')
def health(): return jsonify(status='ok', version=VERSION)

@app.get('/')
def home(): return app.send_static_file('index.html')

# ---------------------------------------------------------------- setup + demo data
def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB); c.executescript(SCHEMA)
    cols = {r[1] for r in c.execute('pragma table_info(documents)')}
    for col in ('filename', 'stored_name'):
        if col not in cols: c.execute(f'alter table documents add column {col} text')
    if not c.execute('select 1 from users').fetchone():
        email, pw = os.environ.get('ADMIN_EMAIL', 'admin@supplier360.local'), os.environ.get('ADMIN_PASSWORD', 'ChangeMe@123')
        c.execute('insert into users(email,name,password_hash,role,created) values(?,?,?,?,?)', (email, 'Administrator', generate_password_hash(pw), 'admin', now()))
        c.execute('insert into users(email,name,password_hash,role,created) values(?,?,?,?,?)', ('manager@supplier360.local', 'Demo Manager', generate_password_hash(os.environ.get('MANAGER_PASSWORD', 'Manager@123')), 'manager', now()))
        print(f'First run: admin {email} / {pw if "ADMIN_PASSWORD" not in os.environ else "(from env)"}  and demo manager manager@supplier360.local / Manager@123. Change these.')
    c.commit(); c.close()

PROFILES = {'low': (4.6, 1, 1, 97, 2, 4.5, 96), 'med': (3, 6, 5, 80, 14, 2.5, 72), 'high': (2, 8, 9, 62, 30, 2, 55)}
DEMO = [('Deccan Auto Electricals', 'Electronics', 'Pune', 'Maharashtra', 'low', 'ok'), ('Malnad Rubber Works', 'Raw Materials', 'Mysuru', 'Karnataka', 'low', 'ok'),
        ('Nilgiri Fasteners', 'Spare Parts', 'Hosur', 'Tamil Nadu', 'low', 'ok'), ('Kaveri Precision Castings', 'Spare Parts', 'Chennai', 'Tamil Nadu', 'med', 'pending'),
        ('Brahma Steel Forge', 'Raw Materials', 'Jamshedpur', 'Jharkhand', 'med', 'pending'), ('Konkan Bearings', 'Spare Parts', 'Nashik', 'Maharashtra', 'med', 'pending'),
        ('Sahyadri Wiring Harness', 'Electronics', 'Coimbatore', 'Tamil Nadu', 'high', 'expired'), ('Vega Polymer Components', 'Raw Materials', 'Gurugram', 'Haryana', 'high', 'missing')]

def seed_demo():
    c = sqlite3.connect(DB)
    if c.execute('select 1 from suppliers').fetchone(): c.close(); return
    c.close()
    with app.app_context():
        today = dt.date.today()
        for i, (name, cat, city, st, prof, docs) in enumerate(DEMO):
            L = 'ABCDEFGHIJ'
            sid = ex('insert into suppliers(name,reg_no,gst_no,category,city,state,contact,email,demo,status,created,updated) values(?,?,?,?,?,?,?,?,1,?,?,?)',
                     name + ' (DEMO)', f'U{29000 + i}KA2015PTC{100000 + i}', f'29{L[i]}{L[i+1]}ABC{1000 + i}F1Z5', cat, city, st, 'Demo Contact', f'demo{i}@example.com', 'Approved' if prof == 'low' else 'Pending', now(), now())
            ex('update suppliers set code=? where id=?', 'SUP-%04d' % sid, sid)
            for j, m in enumerate(MANDATORY):
                if docs == 'missing' and j >= 3: continue
                exp = (today + dt.timedelta(days=400)).isoformat()
                if docs == 'expired' and j == 3: exp = (today - dt.timedelta(days=40)).isoformat()
                status = 'Pending Verification' if docs == 'pending' and j == 5 else 'Verified'
                ex('insert into documents(supplier_id,category,status,expiry,uploaded,verified_by) values(?,?,?,?,?,?)', sid, m, status, exp, now(), 'manager@supplier360.local')
            for k, days in enumerate((90, 45, 0)):
                p = list(PROFILES[prof]); drift = (k - 1) * (1 if prof == 'low' else -1)  # history shows trends
                p[0] = clamp(p[0] + drift * .3, 1, 5); p[3] = clamp(p[3] + drift * 2, 0, 100); p[6] = clamp(p[6] + drift * 2, 0, 100)
                when = (today - dt.timedelta(days=days)).isoformat()
                aid = ex('insert into assessments(supplier_id,assessed_on,quality_rating,complaints,defect_pct,on_time_pct,delayed_orders,fin_rating,compliance_pct,remarks,created_by,created) values(?,?,?,?,?,?,?,?,?,?,?,?)',
                         sid, when, *p, 'DEMO DATA', 'manager@supplier360.local', when + 'T09:00:00+00:00')
                store_risk(sid, aid, when + 'T09:00:00+00:00')

init_db()
if os.environ.get('DEMO_DATA', '1') == '1' and 'pytest' not in sys.modules: seed_demo()
try:
    create_database_backup()
except Exception:
    app.logger.exception('Startup database backup failed')

if __name__ == '__main__':
    app.run(host='0.0.0.0' if REQUIRE_LOGIN else '127.0.0.1', port=int(os.environ.get('PORT', 5000)), debug=os.environ.get('DEBUG') == '1')
