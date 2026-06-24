from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, subprocess, socket, platform, threading, datetime, os, json, re

app = Flask(__name__)
app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET', 'netwatch-secret-change-in-prod')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = datetime.timedelta(hours=8)
CORS(app, origins="*")
jwt = JWTManager(app)

DB = 'netwatch.db'

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'viewer',
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            device_type TEXT DEFAULT 'host',
            location TEXT,
            status TEXT DEFAULT 'unknown',
            last_seen TEXT,
            latency REAL,
            added_by INTEGER,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            severity TEXT DEFAULT 'info',
            message TEXT NOT NULL,
            source_ip TEXT,
            device_id INTEGER,
            user_id INTEGER,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            target TEXT,
            ip_address TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS port_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            open_ports TEXT,
            scan_type TEXT,
            scanned_by INTEGER,
            created_at TEXT DEFAULT (datetime('now'))
        );
    ''')
    existing = c.execute("SELECT id FROM users WHERE username='admin'").fetchone()
    if not existing:
        c.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
            ('admin', 'admin@netwatch.pro', generate_password_hash('admin123'), 'admin'))
    conn.commit()
    conn.close()

def log_audit(user_id, username, action, target, ip):
    conn = get_db()
    conn.execute("INSERT INTO audit_logs (user_id, username, action, target, ip_address) VALUES (?,?,?,?,?)",
        (user_id, username, action, target, ip))
    conn.commit()
    conn.close()

def log_event(event_type, severity, message, source_ip=None, device_id=None, user_id=None):
    conn = get_db()
    conn.execute("INSERT INTO events (event_type, severity, message, source_ip, device_id, user_id) VALUES (?,?,?,?,?,?)",
        (event_type, severity, message, source_ip, device_id, user_id))
    conn.commit()
    conn.close()

@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')
    if not username or not email or not password:
        return jsonify({'error': 'All fields are required'}), 400
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return jsonify({'error': 'Username can only contain letters, numbers, and underscores'}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
            (username, email, generate_password_hash(password), 'viewer'))
        conn.commit()
        log_event('user_registered', 'info', f"New user registered: {username}")
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username or email already exists'}), 409
    finally:
        conn.close()
    return jsonify({'message': 'Account created successfully'})

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username', '').strip()
    password = data.get('password', '')
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({'error': 'Invalid credentials'}), 401
    token = create_access_token(identity=json.dumps({'id': user['id'], 'username': user['username'], 'role': user['role']}))
    log_audit(user['id'], user['username'], 'LOGIN', 'auth', request.remote_addr)
    return jsonify({'token': token, 'user': {'id': user['id'], 'username': user['username'], 'role': user['role'], 'email': user['email']}})

@app.route('/api/auth/me', methods=['GET'])
@jwt_required()
def me():
    identity = json.loads(get_jwt_identity())
    conn = get_db()
    user = conn.execute("SELECT id, username, email, role, created_at FROM users WHERE id=?", (identity['id'],)).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify(dict(user))

@app.route('/api/stats', methods=['GET'])
@jwt_required()
def stats():
    conn = get_db()
    total_devices = conn.execute("SELECT COUNT(*) as c FROM devices").fetchone()['c']
    online_devices = conn.execute("SELECT COUNT(*) as c FROM devices WHERE status='online'").fetchone()['c']
    offline_devices = conn.execute("SELECT COUNT(*) as c FROM devices WHERE status='offline'").fetchone()['c']
    total_events = conn.execute("SELECT COUNT(*) as c FROM events").fetchone()['c']
    critical_events = conn.execute("SELECT COUNT(*) as c FROM events WHERE severity='critical'").fetchone()['c']
    total_users = conn.execute("SELECT COUNT(*) as c FROM users").fetchone()['c']
    recent_events = conn.execute("SELECT * FROM events ORDER BY created_at DESC LIMIT 5").fetchall()
    conn.close()
    return jsonify({
        'total_devices': total_devices,
        'online_devices': online_devices,
        'offline_devices': offline_devices,
        'total_events': total_events,
        'critical_events': critical_events,
        'total_users': total_users,
        'recent_events': [dict(e) for e in recent_events]
    })

@app.route('/api/devices', methods=['GET'])
@jwt_required()
def get_devices():
    conn = get_db()
    devices = conn.execute("SELECT * FROM devices ORDER BY created_at DESC").fetchall()
    conn.close()
    return jsonify([dict(d) for d in devices])

@app.route('/api/devices', methods=['POST'])
@jwt_required()
def add_device():
    identity = json.loads(get_jwt_identity())
    data = request.json
    name = data.get('name', '').strip()
    ip = data.get('ip_address', '').strip()
    dtype = data.get('device_type', 'host')
    location = data.get('location', '')
    if not name or not ip:
        return jsonify({'error': 'Name and IP required'}), 400
    conn = get_db()
    conn.execute("INSERT INTO devices (name, ip_address, device_type, location, added_by) VALUES (?,?,?,?,?)",
        (name, ip, dtype, location, identity['id']))
    conn.commit()
    conn.close()
    log_audit(identity['id'], identity['username'], 'ADD_DEVICE', ip, request.remote_addr)
    log_event('device_added', 'info', f"Device {name} ({ip}) added", ip)
    return jsonify({'message': 'Device added'})

@app.route('/api/devices/<int:device_id>', methods=['DELETE'])
@jwt_required()
def delete_device(device_id):
    identity = json.loads(get_jwt_identity())
    if identity['role'] != 'admin':
        return jsonify({'error': 'Forbidden'}), 403
    conn = get_db()
    device = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    if not device:
        return jsonify({'error': 'Not found'}), 404
    conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
    conn.commit()
    conn.close()
    log_audit(identity['id'], identity['username'], 'DELETE_DEVICE', device['ip_address'], request.remote_addr)
    return jsonify({'message': 'Device deleted'})

@app.route('/api/devices/<int:device_id>/ping', methods=['POST'])
@jwt_required()
def ping_device(device_id):
    identity = json.loads(get_jwt_identity())
    conn = get_db()
    device = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
    conn.close()
    if not device:
        return jsonify({'error': 'Device not found'}), 404
    ip = device['ip_address']
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        result = subprocess.run(['ping', param, '4', ip], capture_output=True, text=True, timeout=10)
        output = result.stdout
        latency = None
        status = 'offline'
        if result.returncode == 0:
            status = 'online'
            match = re.search(r'(?:time=|avg[^=]+=\s*)(\d+\.?\d*)', output)
            if match:
                latency = float(match.group(1))
        conn = get_db()
        conn.execute("UPDATE devices SET status=?, latency=?, last_seen=datetime('now') WHERE id=?",
            (status, latency, device_id))
        conn.commit()
        conn.close()
        log_event('ping', 'info' if status == 'online' else 'warning',
            f"Ping {ip}: {status}" + (f" ({latency}ms)" if latency else ""), ip, device_id, identity['id'])
        return jsonify({'status': status, 'latency': latency, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scan/ports', methods=['POST'])
@jwt_required()
def scan_ports():
    identity = json.loads(get_jwt_identity())
    data = request.json
    target_ip = data.get('target_ip', '').strip()
    start_port = int(data.get('start_port', 1))
    end_port = int(data.get('end_port', 1024))
    if not target_ip:
        return jsonify({'error': 'Target IP required'}), 400
    if end_port - start_port > 2000:
        return jsonify({'error': 'Max range is 2000 ports'}), 400
    open_ports = []
    def check_port(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            result = s.connect_ex((target_ip, port))
            if result == 0:
                try:
                    service = socket.getservbyport(port)
                except:
                    service = 'unknown'
                open_ports.append({'port': port, 'service': service})
            s.close()
        except:
            pass
    threads = []
    for port in range(start_port, end_port + 1):
        t = threading.Thread(target=check_port, args=(port,))
        threads.append(t)
        t.start()
        if len(threads) >= 100:
            for t in threads:
                t.join()
            threads = []
    for t in threads:
        t.join()
    open_ports.sort(key=lambda x: x['port'])
    conn = get_db()
    conn.execute("INSERT INTO port_scans (target_ip, open_ports, scan_type, scanned_by) VALUES (?,?,?,?)",
        (target_ip, json.dumps(open_ports), f"{start_port}-{end_port}", identity['id']))
    conn.commit()
    conn.close()
    log_audit(identity['id'], identity['username'], 'PORT_SCAN', target_ip, request.remote_addr)
    log_event('port_scan', 'info', f"Port scan on {target_ip} ({start_port}-{end_port}): {len(open_ports)} open", target_ip, None, identity['id'])
    return jsonify({'target_ip': target_ip, 'open_ports': open_ports, 'total_open': len(open_ports)})

@app.route('/api/events', methods=['GET'])
@jwt_required()
def get_events():
    severity = request.args.get('severity')
    limit = int(request.args.get('limit', 100))
    conn = get_db()
    if severity:
        events = conn.execute("SELECT * FROM events WHERE severity=? ORDER BY created_at DESC LIMIT ?",
            (severity, limit)).fetchall()
    else:
        events = conn.execute("SELECT * FROM events ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return jsonify([dict(e) for e in events])

@app.route('/api/users', methods=['GET'])
@jwt_required()
def get_users():
    identity = json.loads(get_jwt_identity())
    if identity['role'] != 'admin':
        return jsonify({'error': 'Forbidden'}), 403
    conn = get_db()
    users = conn.execute("SELECT id, username, email, role, created_at FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])

@app.route('/api/users', methods=['POST'])
@jwt_required()
def create_user():
    identity = json.loads(get_jwt_identity())
    if identity['role'] != 'admin':
        return jsonify({'error': 'Forbidden'}), 403
    data = request.json
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')
    role = data.get('role', 'viewer')
    if not username or not email or not password:
        return jsonify({'error': 'All fields required'}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
            (username, email, generate_password_hash(password), role))
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username or email already exists'}), 409
    finally:
        conn.close()
    log_audit(identity['id'], identity['username'], 'CREATE_USER', username, request.remote_addr)
    return jsonify({'message': 'User created'})

@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@jwt_required()
def delete_user(user_id):
    identity = json.loads(get_jwt_identity())
    if identity['role'] != 'admin':
        return jsonify({'error': 'Forbidden'}), 403
    if user_id == identity['id']:
        return jsonify({'error': 'Cannot delete yourself'}), 400
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()
    log_audit(identity['id'], identity['username'], 'DELETE_USER', str(user_id), request.remote_addr)
    return jsonify({'message': 'User deleted'})

@app.route('/api/audit', methods=['GET'])
@jwt_required()
def get_audit():
    identity = json.loads(get_jwt_identity())
    if identity['role'] != 'admin':
        return jsonify({'error': 'Forbidden'}), 403
    limit = int(request.args.get('limit', 100))
    conn = get_db()
    logs = conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return jsonify([dict(l) for l in logs])

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
