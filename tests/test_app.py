import os, sys, tempfile
os.environ['DB_PATH'] = os.path.join(tempfile.mkdtemp(), 't.db'); os.environ['SECRET_KEY'] = 'test'; os.environ['REQUIRE_LOGIN'] = '1'
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import app as A

GOOD = dict(quality_rating=5, complaints=0, defect_pct=0, on_time_pct=100, delayed_orders=0, fin_rating=5, compliance_pct=100)
FULL = [dict(category=c, status='Verified', expiry='2999-01-01') for c in A.MANDATORY]

def test_low_risk():
    r = A.compute(1, FULL, GOOD); assert r['score'] == 0 and r['level'] == 'LOW' and not r['flags']
def test_weights_formula():
    a = dict(GOOD, quality_rating=1, defect_pct=10, complaints=0)  # quality risk 50+30 = 80 -> 80*.25 = 20
    assert A.compute(1, FULL, a)['score'] == 20.0
def test_critical_override_beats_good_average():
    docs = [dict(FULL[0], expiry='2000-01-01')] + FULL[1:]
    r = A.compute(1, docs, GOOD); assert r['level'] == 'HIGH' and r['flags'] and r['score'] < 30
def test_missing_doc_and_invalid_registration_flagged():
    r = A.compute(0, FULL[:5], GOOD); assert len(r['flags']) == 2 and r['level'] == 'HIGH'

def client():
    c = A.app.test_client(); t = c.post('/api/auth/login', json={'email': 'admin@supplier360.local', 'password': 'ChangeMe@123'}).json['token']
    return c, {'Authorization': 'Bearer ' + t}

def test_flow_history_duplicates_and_permissions():
    c, h = client()
    assert c.get('/api/suppliers').status_code == 401
    assert c.post('/api/auth/login', json={'email': 'x@y.com', 'password': 'bad'}).status_code == 401
    s = dict(name='T Co', reg_no='R1', gst_no='29ABCDE1234F1Z5', category='Spare Parts')
    sid = c.post('/api/suppliers', json=s, headers=h).json['id']
    assert c.post('/api/suppliers', json=s, headers=h).status_code == 409
    assert c.post('/api/suppliers', json=dict(s, gst_no='bad', reg_no='R2'), headers=h).status_code == 400
    for _ in range(2): assert c.post('/api/assessments', json=dict(GOOD, supplier_id=sid), headers=h).status_code == 201
    d = c.get(f'/api/suppliers/{sid}', headers=h).json; assert len(d['history']) == 2   # past values are kept
    assert c.post(f'/api/approvals/{sid}/approve', headers=h).status_code == 409        # missing docs -> HIGH
    assert c.put('/api/settings', json={'weights': {'doc': 50, 'quality': 25, 'delivery': 20, 'compliance': 15, 'financial': 10}, 'thresholds': {'low': 30, 'medium': 60}}, headers=h).status_code == 400
    c.post('/api/users', json={'email': 'm@x.com', 'password': 'Password1', 'role': 'manager'}, headers=h)
    t = c.post('/api/auth/login', json={'email': 'm@x.com', 'password': 'Password1'}).json['token']
    assert c.get('/api/audit', headers={'Authorization': 'Bearer ' + t}).status_code == 403


# ---------------------------------------------------------------- v1.2 additions
import io

def _supplier(c, h, n):
    s = dict(name=f'Co {n}', reg_no=f'REG{n}', gst_no='29ABCDE%04dF1Z5' % n, category='Spare Parts')
    return c.post('/api/suppliers', json=s, headers=h).json['id']

def test_document_upload_validation_and_download():
    c, h = client(); sid = _supplier(c, h, 11)
    ok = c.post(f'/api/documents/{sid}', data={'category': 'GST Certificate', 'file': (io.BytesIO(b'%PDF-1.4 test'), 'gst.pdf')}, headers=h, content_type='multipart/form-data')
    assert ok.status_code == 201
    fake = c.post(f'/api/documents/{sid}', data={'category': 'GST Certificate', 'file': (io.BytesIO(b'MZ evil'), 'gst.pdf')}, headers=h, content_type='multipart/form-data')
    assert fake.status_code == 400
    exe = c.post(f'/api/documents/{sid}', data={'category': 'GST Certificate', 'file': (io.BytesIO(b'%PDF'), 'run.exe')}, headers=h, content_type='multipart/form-data')
    assert exe.status_code == 400
    assert c.post(f'/api/documents/{sid}', json={'category': 'Nonsense'}, headers=h).status_code == 400
    did = c.get(f'/api/suppliers/{sid}', headers=h).json['documents'][0]['id']
    r = c.get(f'/api/documents/{did}/file', headers=h); assert r.status_code == 200 and r.data.startswith(b'%PDF')
    assert c.get(f'/api/documents/{did}/file').status_code == 401
    assert c.put('/api/documents/99999/verify', json={'status': 'Verified'}, headers=h).status_code == 404

def test_compare_and_approval_history():
    c, h = client(); a, b = _supplier(c, h, 21), _supplier(c, h, 22)
    for sid in (a, b): c.post('/api/assessments', json=dict(GOOD, supplier_id=sid), headers=h)
    r = c.get(f'/api/compare?ids={a},{b}', headers=h); assert r.status_code == 200 and len(r.json) == 2 and r.json[0]['risk']['score'] is not None
    assert c.get(f'/api/compare?ids={a}', headers=h).status_code == 400
    c.post(f'/api/approvals/{a}/reject', json={'note': 'incomplete'}, headers=h)
    ap = c.get(f'/api/suppliers/{a}', headers=h).json['approvals']; assert ap and 'incomplete' in ap[0]['detail']

def test_password_change_and_login_throttle():
    c, h = client()
    c.post('/api/users', json={'email': 'pw@x.com', 'password': 'Password1', 'role': 'manager'}, headers=h)
    t = c.post('/api/auth/login', json={'email': 'pw@x.com', 'password': 'Password1'}).json['token']; mh = {'Authorization': 'Bearer ' + t}
    assert c.put('/api/auth/password', json={'current': 'wrong', 'new': 'NewPassword1'}, headers=mh).status_code == 400
    assert c.put('/api/auth/password', json={'current': 'Password1', 'new': 'NewPassword1'}, headers=mh).status_code == 200
    assert c.post('/api/auth/login', json={'email': 'pw@x.com', 'password': 'NewPassword1'}).status_code == 200
    codes = [c.post('/api/auth/login', json={'email': 'victim@x.com', 'password': 'nope'}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[-1] == 429

def test_contact_form_json_errors_and_health():
    c, h = client()
    assert c.post('/api/contact', json={'name': 'Ana', 'email': 'ana@x.com'}).status_code == 201
    assert c.post('/api/contact', json={'name': '', 'email': 'bad'}).status_code == 400
    assert c.get('/api/inquiries', headers=h).json[0]['name'] == 'Ana'
    r = c.get('/api/does-not-exist'); assert r.status_code == 404 and r.is_json
    assert c.get('/api/health').json['status'] == 'ok'

def test_backup_creates_and_releases_file():
    p = A.create_database_backup(force=True); assert p and os.path.isfile(p)
    os.remove(p)  # would fail on Windows if the connection had been left open
