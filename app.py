import os, uuid, sqlite3, zipfile, io
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
from flask import (Flask, render_template, request, redirect,
                   url_for, session, send_from_directory, flash, abort, send_file)
from werkzeug.utils import secure_filename

BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')
DB_PATH    = os.environ.get('DB_PATH', os.path.join(BASE_DIR, 'portal.db'))
SECRET_KEY = os.environ.get('SECRET_KEY', 'dafi-artsy-change-this-2024')
ALLOWED    = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_MB     = 50
DOWNLOAD_EXPIRY_DAYS = 365

os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config['MAX_CONTENT_LENGTH'] = MAX_MB * 1024 * 1024

# ── DB ────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL, name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'client', created_at TEXT NOT NULL,
            download_enabled INTEGER NOT NULL DEFAULT 0,
            download_enabled_at TEXT
        );
        CREATE TABLE IF NOT EXISTS images (
            id TEXT PRIMARY KEY, filename TEXT NOT NULL,
            original_name TEXT NOT NULL, client_id TEXT NOT NULL,
            is_public INTEGER NOT NULL DEFAULT 0, caption TEXT DEFAULT '',
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY (client_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY, sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL, body TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0, sent_at TEXT NOT NULL,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        );
    """)
    for col in ['download_enabled INTEGER NOT NULL DEFAULT 0', 'download_enabled_at TEXT']:
        try: c.execute(f"ALTER TABLE users ADD COLUMN {col}")
        except: pass
    if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        h = bcrypt.hashpw(b'admin123', bcrypt.gensalt()).decode()
        c.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",
                  ('admin-001','admin@dafiartsy.com',h,'Dafi Artsy Admin','admin',
                   datetime.utcnow().isoformat(),0,None))
    conn.commit(); conn.close()

init_db()

# ── Helpers ───────────────────────────────
def allowed_file(f): return '.' in f and f.rsplit('.',1)[1].lower() in ALLOWED
def utcnow(): return datetime.now(timezone.utc)

def download_active(u):
    if not u['download_enabled'] or not u['download_enabled_at']: return False
    dt = datetime.fromisoformat(u['download_enabled_at'])
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return utcnow() < dt + timedelta(days=DOWNLOAD_EXPIRY_DAYS)

def download_expiry(u):
    if not u['download_enabled_at']: return None
    try:
        dt = datetime.fromisoformat(u['download_enabled_at'])
        if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
        return (dt + timedelta(days=DOWNLOAD_EXPIRY_DAYS)).strftime('%d %b %Y')
    except: return None

def unread(uid):
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) FROM messages WHERE recipient_id=? AND is_read=0",(uid,)).fetchone()[0]
    conn.close(); return n

def login_required(f):
    @wraps(f)
    def inner(*a,**kw):
        if 'user_id' not in session: flash('Please sign in.','error'); return redirect(url_for('login'))
        return f(*a,**kw)
    return inner

def admin_required(f):
    @wraps(f)
    def inner(*a,**kw):
        if 'user_id' not in session: return redirect(url_for('login'))
        if session.get('role') != 'admin': abort(403)
        return f(*a,**kw)
    return inner

# ── Auth ──────────────────────────────────
@app.route('/')
def index():
    if 'user_id' not in session: return redirect(url_for('login'))
    return redirect(url_for('admin_dashboard') if session['role']=='admin' else url_for('client_dashboard'))

@app.route('/login', methods=['GET','POST'])
def login():
    if 'user_id' in session: return redirect(url_for('index'))
    if request.method == 'POST':
        email = request.form.get('email','').strip().lower()
        pw = request.form.get('password','').encode()
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        conn.close()
        if user and bcrypt.checkpw(pw, user['password'].encode()):
            session.clear()
            session['user_id'] = user['id']; session['role'] = user['role']
            session['name'] = user['name']; session['email'] = user['email']
            return redirect(url_for('admin_dashboard') if user['role']=='admin' else url_for('client_dashboard'))
        flash('Incorrect email or password.','error')
    return render_template('login.html')

@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('login'))

# ── Admin ─────────────────────────────────
@app.route('/admin')
@admin_required
def admin_dashboard():
    conn = get_db()
    clients = conn.execute("SELECT * FROM users WHERE role='client' ORDER BY created_at DESC").fetchall()
    images  = conn.execute("SELECT i.*,u.name AS client_name FROM images i JOIN users u ON i.client_id=u.id ORDER BY i.uploaded_at DESC").fetchall()
    conn.close()
    dl = {c['id']:{'active':download_active(c),'expiry':download_expiry(c),'enabled':bool(c['download_enabled'])} for c in clients}
    return render_template('admin_dashboard.html', clients=clients, images=images, dl_status=dl, unread=unread(session['user_id']))

@app.route('/admin/create-client', methods=['POST'])
@admin_required
def create_client():
    name=request.form.get('name','').strip(); email=request.form.get('email','').strip().lower(); pw=request.form.get('password','').strip()
    if not all([name,email,pw]): flash('All fields required.','error'); return redirect(url_for('admin_dashboard'))
    conn=get_db()
    if conn.execute("SELECT 1 FROM users WHERE email=?",(email,)).fetchone():
        conn.close(); flash('Email already exists.','error'); return redirect(url_for('admin_dashboard'))
    h=bcrypt.hashpw(pw.encode(),bcrypt.gensalt()).decode()
    conn.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),email,h,name,'client',datetime.utcnow().isoformat(),0,None))
    conn.commit(); conn.close(); flash(f'Account created for {name}.','success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/upload', methods=['POST'])
@admin_required
def upload_images():
    client_id=request.form.get('client_id','').strip(); caption=request.form.get('caption','').strip()
    is_public=1 if request.form.get('is_public') else 0; files=request.files.getlist('images')
    if not client_id: flash('Select a client.','error'); return redirect(url_for('admin_dashboard'))
    conn=get_db()
    if not conn.execute("SELECT 1 FROM users WHERE id=?",(client_id,)).fetchone():
        conn.close(); flash('Client not found.','error'); return redirect(url_for('admin_dashboard'))
    folder=os.path.join(UPLOAD_DIR,client_id); os.makedirs(folder,exist_ok=True)
    saved=0
    for f in files:
        if f and f.filename and allowed_file(f.filename):
            ext=f.filename.rsplit('.',1)[1].lower(); name=f"{uuid.uuid4()}.{ext}"
            f.save(os.path.join(folder,name))
            conn.execute("INSERT INTO images VALUES (?,?,?,?,?,?,?)",(str(uuid.uuid4()),name,secure_filename(f.filename),client_id,is_public,caption,datetime.utcnow().isoformat()))
            saved+=1
    conn.commit(); conn.close()
    flash(f'{saved} image{"s" if saved!=1 else ""} uploaded.' if saved else 'No valid images.','success' if saved else 'error')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/toggle/<image_id>', methods=['POST'])
@admin_required
def toggle_privacy(image_id):
    conn=get_db(); row=conn.execute("SELECT is_public FROM images WHERE id=?",(image_id,)).fetchone()
    if row: conn.execute("UPDATE images SET is_public=? WHERE id=?",(0 if row['is_public'] else 1,image_id)); conn.commit()
    conn.close(); return redirect(url_for('admin_dashboard'))

@app.route('/admin/delete-image/<image_id>', methods=['POST'])
@admin_required
def delete_image(image_id):
    conn=get_db(); row=conn.execute("SELECT * FROM images WHERE id=?",(image_id,)).fetchone()
    if row:
        p=os.path.join(UPLOAD_DIR,row['client_id'],row['filename'])
        if os.path.isfile(p): os.remove(p)
        conn.execute("DELETE FROM images WHERE id=?",(image_id,)); conn.commit()
    conn.close(); flash('Image deleted.','success'); return redirect(url_for('admin_dashboard'))

@app.route('/admin/delete-client/<client_id>', methods=['POST'])
@admin_required
def delete_client(client_id):
    conn=get_db()
    for r in conn.execute("SELECT filename FROM images WHERE client_id=?",(client_id,)).fetchall():
        p=os.path.join(UPLOAD_DIR,client_id,r['filename'])
        if os.path.isfile(p): os.remove(p)
    conn.execute("DELETE FROM images WHERE client_id=?",(client_id,))
    conn.execute("DELETE FROM messages WHERE sender_id=? OR recipient_id=?",(client_id,client_id))
    conn.execute("DELETE FROM users WHERE id=?",(client_id,))
    conn.commit(); conn.close(); flash('Client deleted.','success'); return redirect(url_for('admin_dashboard'))

@app.route('/admin/download-access/<client_id>', methods=['POST'])
@admin_required
def set_download_access(client_id):
    action=request.form.get('action'); conn=get_db()
    if not conn.execute("SELECT 1 FROM users WHERE id=? AND role='client'",(client_id,)).fetchone():
        conn.close(); flash('Client not found.','error'); return redirect(url_for('admin_dashboard'))
    if action=='enable':
        conn.execute("UPDATE users SET download_enabled=1,download_enabled_at=? WHERE id=?",(utcnow().isoformat(),client_id))
        flash('Download access enabled (365 days).','success')
    elif action=='disable':
        conn.execute("UPDATE users SET download_enabled=0 WHERE id=?",(client_id,)); flash('Download access revoked.','success')
    conn.commit(); conn.close(); return redirect(url_for('admin_dashboard'))

# ── Client ────────────────────────────────
@app.route('/dashboard')
@login_required
def client_dashboard():
    if session['role']=='admin': return redirect(url_for('admin_dashboard'))
    uid=session['user_id']; conn=get_db()
    user=conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
    my=conn.execute("SELECT * FROM images WHERE client_id=? ORDER BY uploaded_at DESC",(uid,)).fetchall()
    pub=conn.execute("SELECT i.*,u.name AS client_name FROM images i JOIN users u ON i.client_id=u.id WHERE i.is_public=1 AND i.client_id!=? ORDER BY i.uploaded_at DESC",(uid,)).fetchall()
    conn.close()
    return render_template('client_dashboard.html', my_images=my, public_images=pub,
                           client_id=uid, unread=unread(uid),
                           can_download=download_active(user), dl_expiry=download_expiry(user))

# ── Messages ──────────────────────────────
@app.route('/messages')
@login_required
def messages():
    uid=session['user_id']; conn=get_db()
    inbox=conn.execute("SELECT m.*,u.name AS sender_name FROM messages m JOIN users u ON m.sender_id=u.id WHERE m.recipient_id=? ORDER BY m.sent_at DESC",(uid,)).fetchall()
    clients=conn.execute("SELECT id,name FROM users WHERE role='client' ORDER BY name").fetchall() if session['role']=='admin' else None
    conn.execute("UPDATE messages SET is_read=1 WHERE recipient_id=?",(uid,)); conn.commit(); conn.close()
    return render_template('messages.html', inbox=inbox, clients=clients, unread=0)

@app.route('/messages/send', methods=['POST'])
@login_required
def send_message():
    uid=session['user_id']; body=request.form.get('body','').strip()
    if not body: flash('Message is empty.','error'); return redirect(url_for('messages'))
    if session['role']=='admin': rid=request.form.get('recipient_id','').strip()
    else:
        conn=get_db(); a=conn.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone(); conn.close()
        rid=a['id'] if a else None
    if not rid: flash('Recipient not found.','error'); return redirect(url_for('messages'))
    conn=get_db(); conn.execute("INSERT INTO messages VALUES (?,?,?,?,?,?)",(str(uuid.uuid4()),uid,rid,body,0,datetime.utcnow().isoformat())); conn.commit(); conn.close()
    flash('Message sent.','success'); return redirect(url_for('messages'))

# ── Image serving ─────────────────────────
@app.route('/img/<client_id>/<filename>')
@login_required
def serve_image(client_id, filename):
    filename=secure_filename(filename); client_id=secure_filename(client_id)
    conn=get_db(); img=conn.execute("SELECT * FROM images WHERE client_id=? AND filename=?",(client_id,filename)).fetchone(); conn.close()
    if not img: abort(404)
    if session['role']!='admin':
        if img['client_id']!=session['user_id'] and not img['is_public']: abort(403)
    return send_from_directory(os.path.join(UPLOAD_DIR,client_id), filename)

@app.route('/download/image/<image_id>')
@login_required
def download_image(image_id):
    uid=session['user_id']; conn=get_db()
    img=conn.execute("SELECT * FROM images WHERE id=?",(image_id,)).fetchone()
    if not img: conn.close(); abort(404)
    if session['role']!='admin':
        if img['client_id']!=uid: conn.close(); abort(403)
        user=conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone(); conn.close()
        if not download_active(user): abort(403)
    else: conn.close()
    path=os.path.join(UPLOAD_DIR,img['client_id'],img['filename'])
    if not os.path.isfile(path): abort(404)
    return send_from_directory(os.path.join(UPLOAD_DIR,img['client_id']),img['filename'],as_attachment=True,download_name=img['original_name'])

@app.route('/download/gallery')
@login_required
def download_gallery():
    if session['role']=='admin': abort(403)
    uid=session['user_id']; conn=get_db()
    user=conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
    if not download_active(user): conn.close(); abort(403)
    images=conn.execute("SELECT * FROM images WHERE client_id=?",(uid,)).fetchall(); conn.close()
    if not images: flash('No images to download.','error'); return redirect(url_for('client_dashboard'))
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as zf:
        for img in images:
            p=os.path.join(UPLOAD_DIR,uid,img['filename'])
            if os.path.isfile(p): zf.write(p,img['original_name'])
    buf.seek(0)
    safe=secure_filename(session['name'].replace(' ','_'))
    return send_file(buf,mimetype='application/zip',as_attachment=True,download_name=f"DafiArtsy_{safe}_Gallery.zip")

# ── Errors ────────────────────────────────
@app.errorhandler(403)
def e403(e): return render_template('error.html',code=403,msg="Access denied."),403
@app.errorhandler(404)
def e404(e): return render_template('error.html',code=404,msg="Page not found."),404
@app.errorhandler(413)
def e413(e): flash(f'File too large. Max {MAX_MB}MB.','error'); return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    port=int(os.environ.get('PORT',5000))
    debug=os.environ.get('FLASK_ENV')=='development'
    app.run(host='0.0.0.0',port=port,debug=debug)
