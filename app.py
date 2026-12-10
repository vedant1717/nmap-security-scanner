import os
import csv
import json
import uuid
import io
import time
import threading
import re
import zipfile
from functools import wraps
from flask import Flask, request, jsonify, render_template, send_file, session, redirect, url_for, flash
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash
from scanner import scan_ip, scan_all_ports, scan_ip_accessibility, scan_nmap_automator
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.secret_key = 'super_secret_session_key_12345'
JOBS_DIR = os.path.join(app.config['UPLOAD_FOLDER'], 'jobs')
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(JOBS_DIR, exist_ok=True)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            # If AJAX request
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or '/api/' in request.path:
                return jsonify({'error': 'Unauthorized'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Store scan results in memory for simplicity 
scan_jobs = {}

MAX_PARALLEL_SCANS = 50
_prev_cpu_times = None
_cpu_lock = threading.Lock()


def get_system_resources():
    """Return CPU % and RAM usage without external dependencies."""
    global _prev_cpu_times
    cpu_percent = 0.0
    ram_percent = 0.0
    ram_used_gb = 0.0
    ram_total_gb = 0.0
    cpu_cores = os.cpu_count() or 1

    try:
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", wintypes.DWORD),
                    ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            mem = MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                ram_percent = float(mem.dwMemoryLoad)
                ram_total_gb = round(mem.ullTotalPhys / (1024 ** 3), 2)
                ram_used_gb = round((mem.ullTotalPhys - mem.ullAvailPhys) / (1024 ** 3), 2)

            idle_ft, kernel_ft, user_ft = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
            if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle_ft), ctypes.byref(kernel_ft), ctypes.byref(user_ft)):
                def _ft_to_int(ft):
                    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

                idle = _ft_to_int(idle_ft)
                total = _ft_to_int(kernel_ft) + _ft_to_int(user_ft)
                with _cpu_lock:
                    if _prev_cpu_times is not None:
                        prev_idle, prev_total = _prev_cpu_times
                        d_total = total - prev_total
                        d_idle = idle - prev_idle
                        if d_total > 0:
                            cpu_percent = round(max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0)), 1)
                    _prev_cpu_times = (idle, total)
        else:
            with open('/proc/meminfo', 'r', encoding='utf-8') as f:
                meminfo = {}
                for line in f:
                    parts = line.split(':')
                    if len(parts) == 2:
                        meminfo[parts[0].strip()] = int(parts[1].strip().split()[0])
                total_kb = meminfo.get('MemTotal', 0)
                avail_kb = meminfo.get('MemAvailable', meminfo.get('MemFree', 0))
                if total_kb > 0:
                    used_kb = total_kb - avail_kb
                    ram_percent = round((used_kb / total_kb) * 100.0, 1)
                    ram_total_gb = round(total_kb / (1024 ** 2), 2)
                    ram_used_gb = round(used_kb / (1024 ** 2), 2)
            with open('/proc/stat', 'r', encoding='utf-8') as f:
                parts = [int(x) for x in f.readline().split()[1:]]
                idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
                total = sum(parts)
                with _cpu_lock:
                    if _prev_cpu_times is not None:
                        prev_idle, prev_total = _prev_cpu_times
                        d_total = total - prev_total
                        d_idle = idle - prev_idle
                        if d_total > 0:
                            cpu_percent = round(max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0)), 1)
                    _prev_cpu_times = (idle, total)
    except Exception:
        pass

    active_scans = sum(len(j.get('active_targets', {})) for j in scan_jobs.values() if j.get('status') == 'running')
    return {
        'cpu_percent': cpu_percent,
        'ram_percent': ram_percent,
        'ram_used_gb': ram_used_gb,
        'ram_total_gb': ram_total_gb,
        'cpu_cores': cpu_cores,
        'active_scans': active_scans,
    }


def save_job_state(job_id):
    """Atomically persist job progress and remaining targets to disk for crash/power-cut recovery."""
    job = scan_jobs.get(job_id)
    if not job:
        return
    lock = job.get('_lock')
    def _snapshot():
        active_items = [
            {'id': ctx.get('id', key), 'label': ctx['target'], 'target': ctx.get('target_obj')}
            for key, ctx in job.get('active_targets', {}).items()
            if ctx.get('target_obj') is not None
        ]
        upcoming_items = [
            {'id': item['id'], 'label': item['label'], 'target': item['target']}
            for item in job.get('upcoming_targets', [])
        ]
        return {
            'job_id': job_id,
            'type': job.get('type', 'service'),
            'status': job.get('status', 'running'),
            'total': job.get('total', 0),
            'completed': job.get('completed', 0),
            'concurrency': job.get('concurrency', 1),
            'timing': job.get('timing', 'None'),
            'ports': job.get('ports', ''),
            'scan_type': job.get('scan_type', 'port'),
            'created_at': job.get('created_at', time.time()),
            'updated_at': time.time(),
            'results': list(job.get('results', [])),
            'remaining_targets': active_items + upcoming_items,
        }

    if lock:
        with lock:
            payload = _snapshot()
    else:
        payload = _snapshot()

    path = os.path.join(JOBS_DIR, f"{job_id}.json")
    tmp_path = path + ".tmp"
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(payload, f)
        os.replace(tmp_path, path)
    except Exception:
        pass


def load_saved_jobs():
    """Restore persisted scan jobs on startup so interrupted scans can be resumed without re-scanning completed IPs."""
    if not os.path.isdir(JOBS_DIR):
        return
    for fname in os.listdir(JOBS_DIR):
        if not fname.endswith('.json'):
            continue
        path = os.path.join(JOBS_DIR, fname)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            job_id = data.get('job_id') or fname[:-5]
            status = data.get('status', 'completed')
            if status in ('running', 'paused'):
                status = 'interrupted'
            scan_jobs[job_id] = {
                'job_id': job_id,
                'type': data.get('type', 'service'),
                'status': status,
                'total': data.get('total', len(data.get('results', []))),
                'completed': data.get('completed', len(data.get('results', []))),
                'results': data.get('results', []),
                'concurrency': data.get('concurrency', 1),
                'timing': data.get('timing', 'None'),
                'ports': data.get('ports', ''),
                'scan_type': data.get('scan_type', 'port'),
                'created_at': data.get('created_at', time.time()),
                'updated_at': data.get('updated_at', time.time()),
                'active_targets': {},
                'upcoming_targets': data.get('remaining_targets', []),
                '_lock': threading.Lock(),
            }
        except Exception:
            continue


def parse_concurrency(raw_value, default=1):
    """Parse and clamp parallel worker count."""
    try:
        val = int(raw_value)
    except (TypeError, ValueError):
        return default
    return max(1, min(val, MAX_PARALLEL_SCANS))


def parse_ip_targets(targets_text):
    """Parse newline, comma, or whitespace-separated IP/CIDR/hostname targets."""
    if not targets_text:
        return []
    tokens = re.split(r'[\s,;]+', targets_text.strip())
    seen = set()
    targets = []
    for token in tokens:
        ip = token.strip()
        if ip and ip not in seen:
            seen.add(ip)
            targets.append({'ip': ip})
    return targets


def parse_service_targets(targets_text, default_ports='443'):
    """Parse manual IP:Port targets (or plain IPs using default_ports)."""
    if not targets_text:
        return []
    fallback_port = (default_ports or '443').strip() or '443'
    targets = []
    for raw_line in targets_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Support comma-separated IP,Port on a single line (e.g. "10.0.0.1, 443")
        if ',' in line and ':' not in line:
            parts = [p.strip() for p in line.split(',') if p.strip()]
            if len(parts) == 2 and re.fullmatch(r'[0-9,\-]+', parts[1]):
                targets.append({'ip': parts[0], 'port': parts[1]})
                continue
        for token in re.split(r'[\s,;]+', line):
            token = token.strip()
            if not token:
                continue
            if ':' in token:
                ip, port = token.rsplit(':', 1)
                ip = ip.strip()
                port = port.strip() or fallback_port
                if ip:
                    targets.append({'ip': ip, 'port': port})
            else:
                targets.append({'ip': token, 'port': fallback_port})
    return targets


def run_parallel_job(job_id, targets, scan_fn, result_builder, target_key_fn, resume=False):
    """Execute target scans in parallel up to job['concurrency'] workers."""
    job = scan_jobs[job_id]
    lock = job['_lock']

    if not resume:
        with lock:
            job['upcoming_targets'] = [
                {'id': f"t{idx}", 'label': target_key_fn(t), 'target': t}
                for idx, t in enumerate(targets, start=1)
            ]
    save_job_state(job_id)

    with lock:
        remaining_count = len(job.get('upcoming_targets', []))
        job['_worker_count'] = 0
        workers = []

    def worker():
        try:
            while True:
                while job['status'] == 'paused':
                    time.sleep(0.5)

                if job['status'] == 'aborted':
                    break

                with lock:
                    if job['_worker_count'] > max(1, job.get('concurrency', 1)):
                        break
                    upcoming = job.get('upcoming_targets', [])
                    if not upcoming:
                        break
                    item = upcoming.pop(0)
                    target = item['target']
                    target_id = item['id']
                    label = item['label']
                    target_ctx = {
                        'id': target_id,
                        'target': label,
                        'target_obj': target,
                        'start_time': time.time(),
                        'live_output': '',
                        'paused': False,
                        'abort_current': False,
                        'skip_current': False,
                        'restart_current': False,
                        'restarted': False,
                    }
                    job['active_targets'][target_id] = target_ctx
                    job['current_target'] = label
                    job['current_target_start_time'] = target_ctx['start_time']

                try:
                    while True:
                        with lock:
                            target_ctx['start_time'] = time.time()
                        result = scan_fn(target, job, target_ctx)

                        if target_ctx.get('restarted'):
                            target_ctx['restarted'] = False
                            continue

                        if result is None:
                            break

                        formatted = result_builder(target, result)
                        formatted['id'] = target_id
                        with lock:
                            job['results'].append(formatted)
                            job['completed'] += 1
                        break
                finally:
                    with lock:
                        job['active_targets'].pop(target_id, None)
                    save_job_state(job_id)
        finally:
            with lock:
                job['_worker_count'] = max(0, job.get('_worker_count', 1) - 1)

    def spawn_workers_to_target():
        with lock:
            remaining_work = len(job.get('active_targets', {})) + len(job.get('upcoming_targets', []))
            desired = max(1, min(job.get('concurrency', 1), remaining_work or 1))
            while job.get('_worker_count', 0) < desired and job.get('status') in ('running', 'paused'):
                job['_worker_count'] = job.get('_worker_count', 0) + 1
                t = threading.Thread(target=worker)
                t.start()
                workers.append(t)

    job['_spawn_workers'] = spawn_workers_to_target
    spawn_workers_to_target()

    while True:
        with lock:
            pending = [t for t in workers if t.is_alive()]
        if not pending:
            break
        for t in pending:
            t.join(timeout=0.5)

    job.pop('_spawn_workers', None)
    if job['status'] != 'aborted':
        job['status'] = 'completed'
    save_job_state(job_id)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        # Secured password hash derived using pbkdf2/scrypt 
        secure_hash = os.environ.get('ADMIN_PASSWORD_HASH')
        admin_username = os.environ.get('ADMIN_USERNAME', 'vedantpatil')
        
        if secure_hash and username == admin_username and check_password_hash(secure_hash, password):
            session['logged_in'] = True
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/service')
@login_required
def service_scan_page():
    return render_template('index.html')

@app.route('/ports')
@login_required
def port_scan_page():
    return render_template('port_scan.html')

@app.route('/ip_scan')
@login_required
def ip_scan_page():
    return render_template('ip_scan.html')

@app.route('/automator')
@login_required
def automator_scan_page():
    return render_template('automator_scan.html')

@app.route('/api/upload', methods=['POST'])
@login_required
def upload_csv():
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    default_ports = request.form.get('default_ports', '443').strip() or '443'
    concurrency = parse_concurrency(request.form.get('concurrency', 1))

    if targets_text:
        targets = parse_service_targets(targets_text, default_ports=default_ports)
        if not targets:
            return jsonify({'error': 'No valid IP targets provided.'}), 400
    else:
        if 'file' not in request.files:
            return jsonify({'error': 'Please upload a CSV file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.endswith('.csv'):
            return jsonify({'error': 'Invalid file format. Please upload a CSV file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip_col = next((k for k in row.keys() if 'ip' in k.lower()), None)
                    port_col = next((k for k in row.keys() if 'port' in k.lower()), None)
                    if ip_col and port_col and row[ip_col].strip():
                        targets.append({'ip': row[ip_col].strip(), 'port': row[port_col].strip()})
        except Exception as e:
            return jsonify({'error': f"Failed to parse CSV: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" and "Port" columns in CSV.'}), 400

    job_id = str(uuid.uuid4())
    scan_jobs[job_id] = {
        'job_id': job_id,
        'type': 'service',
        'status': 'running',
        'total': len(targets),
        'completed': 0,
        'results': [],
        'concurrency': concurrency,
        'created_at': time.time(),
        'active_targets': {},
        '_lock': threading.Lock(),
    }

    thread = threading.Thread(target=process_scans, args=(job_id, targets))
    thread.start()

    return jsonify({'job_id': job_id, 'concurrency': concurrency, 'message': 'Scan started successfully'})


def process_scans(job_id, targets, resume=False):
    run_parallel_job(
        job_id,
        targets,
        scan_fn=lambda target, job, ctx: scan_ip(target['ip'], target['port'], job=job, target_ctx=ctx),
        result_builder=lambda target, result: {
            'ip': target['ip'],
            'port': target['port'],
            'service': result['service'],
            'version': result['version'],
            'findings': '\n'.join(result['findings']) if result['findings'] else 'No issues found',
            'recommendation': result.get('recommendation', 'N/A'),
            'raw_output': result['raw_output'],
            'command': result['command'],
        },
        target_key_fn=lambda target: f"{target['ip']}:{target['port']}",
        resume=resume,
    )

@app.route('/api/upload_ports', methods=['POST'])
@login_required
def upload_ports_csv():
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    concurrency = parse_concurrency(request.form.get('concurrency', 1))

    if targets_text:
        targets = parse_ip_targets(targets_text)
        if not targets:
            return jsonify({'error': 'No valid IP targets provided.'}), 400
    else:
        if 'file' not in request.files:
            return jsonify({'error': 'Please upload a CSV file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.endswith('.csv'):
            return jsonify({'error': 'Invalid file format. Please upload a CSV file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip_col = next((k for k in row.keys() if 'ip' in k.lower()), None)
                    if ip_col and row[ip_col].strip():
                        targets.append({'ip': row[ip_col].strip()})
        except Exception as e:
            return jsonify({'error': f"Failed to parse CSV: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in CSV.'}), 400

    timing = request.form.get('timing', 'None')
    ports = request.form.get('ports', '')

    job_id = str(uuid.uuid4())
    scan_jobs[job_id] = {
        'job_id': job_id,
        'type': 'port',
        'status': 'running',
        'total': len(targets),
        'completed': 0,
        'results': [],
        'timing': timing,
        'ports': ports,
        'concurrency': concurrency,
        'created_at': time.time(),
        'active_targets': {},
        '_lock': threading.Lock(),
    }

    thread = threading.Thread(target=process_port_scans, args=(job_id, targets))
    thread.start()

    return jsonify({'job_id': job_id, 'concurrency': concurrency, 'message': 'Port scan started successfully'})


def process_port_scans(job_id, targets, resume=False):
    run_parallel_job(
        job_id,
        targets,
        scan_fn=lambda target, job, ctx: scan_all_ports(target['ip'], job=job, target_ctx=ctx),
        result_builder=lambda target, result: {
            'ip': target['ip'],
            'open_ports': result['open_ports'],
            'raw_output': result['raw_output'],
            'command': result['command'],
        },
        target_key_fn=lambda target: target['ip'],
        resume=resume,
    )


@app.route('/api/upload_ip', methods=['POST'])
@login_required
def upload_ip_csv():
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    concurrency = parse_concurrency(request.form.get('concurrency', 1))

    if targets_text:
        targets = parse_ip_targets(targets_text)
        if not targets:
            return jsonify({'error': 'No valid IP targets provided.'}), 400
    else:
        if 'file' not in request.files:
            return jsonify({'error': 'Please upload a CSV file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.endswith('.csv'):
            return jsonify({'error': 'Invalid file format. Please upload a CSV file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip_col = next((k for k in row.keys() if 'ip' in k.lower()), None)
                    if ip_col and row[ip_col].strip():
                        targets.append({'ip': row[ip_col].strip()})
        except Exception as e:
            return jsonify({'error': f"Failed to parse CSV: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in CSV.'}), 400

    job_id = str(uuid.uuid4())
    scan_jobs[job_id] = {
        'job_id': job_id,
        'type': 'ip',
        'status': 'running',
        'total': len(targets),
        'completed': 0,
        'results': [],
        'concurrency': concurrency,
        'created_at': time.time(),
        'active_targets': {},
        '_lock': threading.Lock(),
    }

    thread = threading.Thread(target=process_ip_scans, args=(job_id, targets))
    thread.start()

    return jsonify({'job_id': job_id, 'concurrency': concurrency, 'message': 'IP Accessibility scan started successfully'})


def process_ip_scans(job_id, targets, resume=False):
    run_parallel_job(
        job_id,
        targets,
        scan_fn=lambda target, job, ctx: scan_ip_accessibility(target['ip'], job=job, target_ctx=ctx),
        result_builder=lambda target, result: {
            'ip': target['ip'],
            'accessibility': result['accessibility'],
            'raw_output': result['raw_output'],
            'command': result['command'],
        },
        target_key_fn=lambda target: target['ip'],
        resume=resume,
    )


@app.route('/api/upload_automator', methods=['POST'])
@login_required
def upload_automator_csv():
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    concurrency = parse_concurrency(request.form.get('concurrency', 1))

    if targets_text:
        targets = parse_ip_targets(targets_text)
        if not targets:
            return jsonify({'error': 'No valid IP targets provided.'}), 400
    else:
        if 'file' not in request.files:
            return jsonify({'error': 'Please upload a CSV file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.endswith('.csv'):
            return jsonify({'error': 'Invalid file format. Please upload a CSV file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip_col = next((k for k in row.keys() if 'ip' in k.lower()), None)
                    if ip_col and row[ip_col].strip():
                        targets.append({'ip': row[ip_col].strip()})
        except Exception as e:
            return jsonify({'error': f"Failed to parse CSV: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in CSV.'}), 400

    scan_type = request.form.get('scan_type', 'port')

    job_id = str(uuid.uuid4())
    scan_jobs[job_id] = {
        'type': 'automator',
        'status': 'running',
        'total': len(targets),
        'completed': 0,
        'results': [],
        'scan_type': scan_type,
        'job_id': job_id,
        'concurrency': concurrency,
        'created_at': time.time(),
        'active_targets': {},
        '_lock': threading.Lock(),
    }

    thread = threading.Thread(target=process_automator_scans, args=(job_id, targets, scan_type))
    thread.start()

    return jsonify({'job_id': job_id, 'concurrency': concurrency, 'message': 'Nmap Automator scan started successfully'})


def process_automator_scans(job_id, targets, scan_type, resume=False):
    run_parallel_job(
        job_id,
        targets,
        scan_fn=lambda target, job, ctx: scan_nmap_automator(target['ip'], scan_type, job_id=job_id, job=job, target_ctx=ctx),
        result_builder=lambda target, result: {
            'ip': target['ip'],
            'open_ports': result['open_ports'],
            'findings': '\n'.join(result['findings']) if isinstance(result['findings'], list) else result['findings'],
            'raw_output': result['raw_output'],
            'command': result['command'],
        },
        target_key_fn=lambda target: target['ip'],
        resume=resume,
    )

@app.route('/api/system_resources', methods=['GET'])
@login_required
def system_resources():
    return jsonify(get_system_resources())


@app.route('/api/set_concurrency/<job_id>', methods=['POST'])
@login_required
def set_job_concurrency(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
    if job['status'] in ['completed', 'aborted']:
        return jsonify({'error': 'Job already finished or aborted'}), 400

    data = request.get_json(silent=True) or {}
    new_concurrency = parse_concurrency(data.get('concurrency'), default=job.get('concurrency', 1))
    lock = job.get('_lock')
    if lock:
        with lock:
            job['concurrency'] = new_concurrency
    else:
        job['concurrency'] = new_concurrency

    spawner = job.get('_spawn_workers')
    if callable(spawner):
        spawner()

    save_job_state(job_id)
    return jsonify({'concurrency': new_concurrency, 'message': f'Parallel scan count updated to {new_concurrency}'})


@app.route('/api/status/<job_id>', methods=['GET'])
@login_required
def get_status(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    lock = job.get('_lock')
    now = time.time()
    if lock:
        with lock:
            active_targets = [
                {
                    'id': ctx.get('id', key),
                    'target': ctx['target'],
                    'paused': bool(ctx.get('paused')),
                    'elapsed': int(now - ctx['start_time']),
                }
                for key, ctx in job.get('active_targets', {}).items()
            ]
            upcoming_targets = [
                {'id': item['id'], 'target': item['label']}
                for item in job.get('upcoming_targets', [])
            ]
            results_snapshot = list(job['results'])
            completed = job['completed']
            total = job['total']
            status = job['status']
            concurrency = job.get('concurrency', 1)
    else:
        active_targets = []
        upcoming_targets = []
        results_snapshot = list(job['results'])
        completed = job['completed']
        total = job['total']
        status = job['status']
        concurrency = job.get('concurrency', 1)

    return jsonify({
        'status': status,
        'total': total,
        'completed': completed,
        'results': results_snapshot,
        'active_targets': active_targets,
        'upcoming_targets': upcoming_targets,
        'concurrency': concurrency,
    })


@app.route('/api/target_action/<job_id>', methods=['POST'])
@login_required
def target_action(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    data = request.get_json(silent=True) or {}
    target_id = data.get('target_id')
    action = data.get('action')
    if not target_id or action not in ['delete', 'abort', 'pause', 'resume']:
        return jsonify({'error': 'Invalid target_id or action parameter'}), 400

    if job['status'] in ['completed', 'aborted']:
        return jsonify({'error': 'Job already finished or aborted'}), 400

    lock = job.get('_lock')
    if not lock:
        return jsonify({'error': 'Job does not support per-target actions'}), 400

    with lock:
        if action == 'delete':
            upcoming = job.get('upcoming_targets', [])
            idx = next((i for i, item in enumerate(upcoming) if item['id'] == target_id), None)
            if idx is None:
                return jsonify({'error': 'Upcoming target not found (may have already started)'}), 404
            upcoming.pop(idx)
            job['total'] = max(job['completed'], job['total'] - 1)
            need_save = True
        else:
            need_save = False
            ctx = job.get('active_targets', {}).get(target_id)
            if not ctx:
                return jsonify({'error': 'Active target not found'}), 404

            if action == 'abort':
                ctx['paused'] = False
                ctx['abort_current'] = True
            elif action == 'pause':
                ctx['paused'] = True
            elif action == 'resume':
                ctx['paused'] = False

    if need_save:
        save_job_state(job_id)

    return jsonify({'message': f'Target {action} triggered'})


@app.route('/api/jobs', methods=['GET'])
@login_required
def list_saved_jobs():
    scan_type_filter = request.args.get('type')
    items = []
    for jid, job in scan_jobs.items():
        if scan_type_filter and job.get('type', 'service') != scan_type_filter:
            continue
        remaining = len(job.get('upcoming_targets', [])) + len(job.get('active_targets', {}))
        items.append({
            'job_id': jid,
            'type': job.get('type', 'service'),
            'status': job.get('status', 'completed'),
            'total': job.get('total', 0),
            'completed': job.get('completed', 0),
            'remaining': remaining,
            'concurrency': job.get('concurrency', 1),
            'updated_at': job.get('updated_at', job.get('created_at', 0)),
        })
    items.sort(key=lambda x: x['updated_at'], reverse=True)
    return jsonify({'jobs': items[:10]})


@app.route('/api/job/<job_id>', methods=['DELETE'])
@login_required
def delete_saved_job(job_id):
    job = scan_jobs.get(job_id)
    if job:
        job['status'] = 'aborted'
        scan_jobs.pop(job_id, None)

    path = os.path.join(JOBS_DIR, f"{job_id}.json")
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception as e:
            return jsonify({'error': f'Failed to remove job file: {str(e)}'}), 500

    return jsonify({'message': 'Scan removed successfully'})


@app.route('/api/resume_job/<job_id>', methods=['POST'])
@login_required
def resume_interrupted_job(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    if job.get('status') == 'running':
        return jsonify({'job_id': job_id, 'message': 'Job is already running'})

    remaining = job.get('upcoming_targets', [])
    if not remaining:
        job['status'] = 'completed'
        save_job_state(job_id)
        return jsonify({'job_id': job_id, 'message': 'All targets already completed'})

    data = request.get_json(silent=True) or {}
    if 'concurrency' in data:
        job['concurrency'] = parse_concurrency(data['concurrency'], default=job.get('concurrency', 1))

    job['status'] = 'running'
    job_type = job.get('type', 'service')

    if job_type == 'port':
        thread = threading.Thread(target=process_port_scans, args=(job_id, [], True))
    elif job_type == 'ip':
        thread = threading.Thread(target=process_ip_scans, args=(job_id, [], True))
    elif job_type == 'automator':
        thread = threading.Thread(target=process_automator_scans, args=(job_id, [], job.get('scan_type', 'port'), True))
    else:
        thread = threading.Thread(target=process_scans, args=(job_id, [], True))
    thread.start()

    return jsonify({'job_id': job_id, 'message': 'Resumed remaining targets'})

@app.route('/api/action/<job_id>', methods=['POST'])
@login_required
def job_action(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    action = request.json.get('action')
    if action not in ['pause', 'resume', 'abort', 'skip', 'restart']:
        return jsonify({'error': 'Invalid action parameter'}), 400
        
    if job['status'] in ['completed', 'aborted']:
        return jsonify({'error': 'Job already finished or aborted'}), 400
        
    if action == 'pause':
        job['status'] = 'paused'
    elif action == 'resume':
        job['status'] = 'running'
    elif action == 'abort':
        job['status'] = 'aborted'
    elif action == 'skip':
        lock = job.get('_lock')
        if lock:
            with lock:
                for ctx in job.get('active_targets', {}).values():
                    ctx['skip_current'] = True
        job['skip_current'] = True
    elif action == 'restart':
        lock = job.get('_lock')
        if lock:
            with lock:
                for ctx in job.get('active_targets', {}).values():
                    ctx['restart_current'] = True
        job['restart_current'] = True
        
    return jsonify({'message': f'Job {action} triggered successfully'})

@app.route('/api/troubleshoot/<job_id>', methods=['GET'])
@login_required
def troubleshoot(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    if job['status'] in ['completed', 'aborted', 'paused']:
        return jsonify({'status': 'idle', 'message': f'Scan is currently {job["status"]}.'})

    lock = job.get('_lock')
    if lock and job.get('active_targets'):
        with lock:
            active_items = list(job['active_targets'].values())
        if not active_items:
            return jsonify({'status': 'idle', 'message': 'Initializing targets...'})
        now = time.time()
        longest = min(active_items, key=lambda c: c['start_time'])
        elapsed = int(now - longest['start_time'])
        target_label = ", ".join(c['target'] for c in active_items)
        if len(active_items) > 1:
            target_label = f"{len(active_items)} parallel ({target_label})"
    else:
        target_label = job.get('current_target', 'Pending')
        start_time = job.get('current_target_start_time')
        if not start_time:
            return jsonify({'status': 'idle', 'message': 'Initializing targets...'})
        elapsed = int(time.time() - start_time)

    reason = "Target is responding normally."
    if elapsed > 180:
        reason = "CRITICAL: Scan exceedingly slow. The firewall is likely stealth-dropping probes (filtered ports), or aggressive rate-limiting is occurring."
    elif elapsed > 60:
        reason = "WARNING: Scan taking longer than usual. The host might be rate-limiting requests or has a high latency connection."
        
    return jsonify({
        'status': 'active',
        'current_target': target_label,
        'elapsed_seconds': elapsed,
        'likely_reason': reason
    })

@app.route('/api/live/<job_id>', methods=['GET'])
@login_required
def get_live_output(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'output': 'Job not found.', 'targets': []})

    lock = job.get('_lock')
    if lock:
        with lock:
            active_items = list(job.get('active_targets', {}).values())
            if active_items:
                now = time.time()
                sections = []
                targets_payload = []
                for ctx in active_items:
                    elapsed = int(now - ctx['start_time'])
                    body = ctx.get('live_output') or 'Waiting for NMAP to initialize...'
                    paused = bool(ctx.get('paused'))
                    state_label = f"paused, {elapsed}s" if paused else f"running {elapsed}s"
                    sections.append(f"=== [{ctx['target']}] ({state_label}) ===\n{body}")
                    targets_payload.append({
                        'id': ctx.get('id', ctx['target']),
                        'target': ctx['target'],
                        'paused': paused,
                        'elapsed': elapsed,
                        'output': body,
                    })
                return jsonify({'output': "\n\n".join(sections), 'targets': targets_payload})

    return jsonify({
        'output': job.get('live_output', 'Waiting for NMAP to initialize (Execution allocating)...'),
        'targets': []
    })

@app.route('/api/download/<job_id>', methods=['GET'])
@login_required
def download_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404
        
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['IP', 'Port', 'Service', 'Version', 'Findings', 'Recommendation'])
    
    for res in job['results']:
        writer.writerow([res['ip'], res['port'], res['service'], res['version'], res['findings'], res['recommendation']])
        
    output = io.BytesIO()
    output.write(si.getvalue().encode('utf-8'))
    output.seek(0)
    
    return send_file(
        output,
        mimetype='text/csv',
        as_attachment=True,
        download_name='nmap_scan_report.csv'
    )

@app.route('/api/download_ports/<job_id>', methods=['GET'])
@login_required
def download_ports_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404
        
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['IP', 'Open Ports'])
    
    for res in job['results']:
        writer.writerow([res['ip'], res['open_ports']])
        
    output = io.BytesIO()
    output.write(si.getvalue().encode('utf-8'))
    output.seek(0)
    
    return send_file(
        output,
        mimetype='text/csv',
        as_attachment=True,
        download_name='open_ports_report.csv'
    )

@app.route('/api/download_ip/<job_id>', methods=['GET'])
@login_required
def download_ip_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404
        
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['IP', 'Accessibility'])
    
    for res in job['results']:
        writer.writerow([res['ip'], res['accessibility']])
        
    output = io.BytesIO()
    output.write(si.getvalue().encode('utf-8'))
    output.seek(0)
    
    return send_file(
        output,
        mimetype='text/csv',
        as_attachment=True,
        download_name='ip_accessibility_report.csv'
    )

import html as html_lib
import re

@app.route('/api/download_raw/<job_id>/<ip>/<port>', methods=['GET'])
@login_required
def download_raw(job_id, ip, port):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    for res in job['results']:
        if res['ip'] == ip and res['port'] == port:
            raw_output = res['raw_output']
            findings = res['findings']
            
            # HTML escape the output to prevent injection and format
            escaped_output = html_lib.escape(raw_output)
            raw_lines = escaped_output.split('\n')
            
            unwanted_prefixes = (
                'Stats:',
                'Starting Nmap',
                'Nmap done:',
                'Nmap scan report for',
                'Host is up'
            )
            
            lines = []
            for line in raw_lines:
                line_stripped = line.strip()
                if line_stripped.startswith(unwanted_prefixes):
                    continue
                if 'Timing: About' in line_stripped:
                    continue
                lines.append(line)
            
            bad_keywords = ['TLSv1.0', 'TLSv1.1']
            if 'Expired' in findings:
                bad_keywords.append('Not valid after:')
            if 'Self-signed' in findings or 'non-trusted' in findings:
                bad_keywords.extend(['Issuer:', 'Subject:'])
            
            # Dynamically pull specific weak ciphers from the finding log
            findings_ciphers = re.findall(r'TLS_[A-Z0-9_]+WITH[A-Z0-9_]+', findings)
            bad_keywords.extend(findings_ciphers)
            
            target_version = res.get('version', '')
            
            highlighted_lines = []
            for line in lines:
                is_bad = False
                for kw in bad_keywords:
                    if kw in line:
                        is_bad = True
                        break
                        
                # Version Disclosure Strict Regex Matching
                if not is_bad and re.match(r'^\d+/(tcp|udp)\s+open', line):
                    # Extract the trailing string mapping beyond the port and service name natively
                    v_match = re.search(r'^\d+/(tcp|udp)\s+open\s+[\w\-\/\.]+\s+(.*)$', line)
                    if v_match:
                        v_part = v_match.group(2).strip()
                        if v_part and not v_part.startswith('|') and not v_part.startswith('_') and bool(re.search(r'\d', v_part)):
                            is_bad = True
                
                if is_bad:
                    highlighted_lines.append(f'<span style="color: #ff5555; font-weight: bold;">{line}</span>')
                else:
                    highlighted_lines.append(line)
                    
            final_html = f"""<!DOCTYPE html>
<html>
<head>
<title>NMAP Output - {ip}:{port}</title>
<style>
body {{ background-color: #0d1117; color: #c9d1d9; font-family: monospace; padding: 20px; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; line-height: 1.4; }}
</style>
</head>
<body>
<h2>NMAP Scan Result for {ip}:{port}</h2>
<p style="color:#8b949e; font-size: 0.9em;">Command: {html_lib.escape(res['command'])}</p>
<hr style="border:1px solid #30363d; margin-bottom:20px;">
<pre>
{chr(10).join(highlighted_lines)}
</pre>
</body>
</html>"""
            
            output_io = io.BytesIO()
            output_io.write(final_html.encode('utf-8'))
            output_io.seek(0)
            
            return send_file(
                output_io,
                mimetype='text/html',
                as_attachment=True,
                download_name=f'nmap_output_{ip}_{port}.html'
            )
            
    return jsonify({'error': 'Result not found for the specified Target'}), 404

@app.route('/api/download_ports_raw/<job_id>/<ip>', methods=['GET'])
@login_required
def download_ports_raw(job_id, ip):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    for res in job['results']:
        if res['ip'] == ip:
            raw_output = res['raw_output']
            escaped_output = html_lib.escape(raw_output)
            raw_lines = escaped_output.split('\n')
            
            unwanted_prefixes = (
                'Stats:',
                'Starting Nmap',
                'Nmap done:',
                'Nmap scan report for',
                'Host is up'
            )
            
            lines = []
            for line in raw_lines:
                line_stripped = line.strip()
                if line_stripped.startswith(unwanted_prefixes):
                    continue
                if 'Timing: About' in line_stripped:
                    continue
                lines.append(line)
                
            final_html = f"""<!DOCTYPE html>
<html>
<head>
<title>NMAP Open Ports - {ip}</title>
<style>
body {{ background-color: #0d1117; color: #c9d1d9; font-family: monospace; padding: 20px; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; line-height: 1.4; }}
</style>
</head>
<body>
<h2>NMAP Open Ports Result for {ip}</h2>
<p style="color:#8b949e; font-size: 0.9em;">Command: {html_lib.escape(res['command'])}</p>
<hr style="border:1px solid #30363d; margin-bottom:20px;">
<pre>
{chr(10).join(lines)}
</pre>
</body>
</html>"""
            
            output_io = io.BytesIO()
            output_io.write(final_html.encode('utf-8'))
            output_io.seek(0)
            
            return send_file(
                output_io,
                mimetype='text/html',
                as_attachment=True,
                download_name=f'nmap_ports_{ip}.html'
            )
            
    return jsonify({'error': 'Result not found for the specified Target'}), 404

@app.route('/api/download_target_raw/<job_id>/<ip>', methods=['GET'])
@login_required
def download_target_raw(job_id, ip):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    for res in job['results']:
        if res['ip'] == ip:
            raw_output = res['raw_output']
            escaped_output = html_lib.escape(raw_output)
            
            final_html = f"""<!DOCTYPE html>
<html>
<head>
<title>NMAP Scan - {ip}</title>
<style>
body {{ background-color: #0d1117; color: #c9d1d9; font-family: monospace; padding: 20px; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; line-height: 1.4; }}
</style>
</head>
<body>
<h2>NMAP Scan Result for {ip}</h2>
<p style="color:#8b949e; font-size: 0.9em;">Command: {html_lib.escape(res['command'])}</p>
<hr style="border:1px solid #30363d; margin-bottom:20px;">
<pre>
{escaped_output}
</pre>
</body>
</html>"""
            
            output_io = io.BytesIO()
            output_io.write(final_html.encode('utf-8'))
            output_io.seek(0)
            
            return send_file(
                output_io,
                mimetype='text/html',
                as_attachment=True,
                download_name=f'nmap_targetscan_{ip}.html'
            )
            
    return jsonify({'error': 'Result not found'}), 404

@app.route('/api/download_automator/<job_id>', methods=['GET'])
@login_required
def download_automator_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404
        
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['IP', 'Open Ports', 'Findings'])
    
    for res in job['results']:
        writer.writerow([res['ip'], res['open_ports'], res['findings']])
        
    output = io.BytesIO()
    output.write(si.getvalue().encode('utf-8'))
    output.seek(0)
    
    return send_file(
        output,
        mimetype='text/csv',
        as_attachment=True,
        download_name='nmap_automator_report.csv'
    )

@app.route('/api/download_automator_raw/<job_id>/<ip>', methods=['GET'])
@login_required
def download_automator_raw(job_id, ip):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404
        
    for res in job['results']:
        if res['ip'] == ip:
            raw_output = res['raw_output']
            escaped_output = html_lib.escape(raw_output)
            raw_lines = escaped_output.split('\n')
            
            unwanted_prefixes = (
                'Stats:',
                'Starting Nmap',
                'Nmap done:',
                'Nmap scan report for',
                'Host is up'
            )
            
            lines = []
            for line in raw_lines:
                line_stripped = line.strip()
                if line_stripped.startswith(unwanted_prefixes):
                    continue
                if 'Timing: About' in line_stripped or 'elapsed -' in line_stripped:
                    continue
                lines.append(line)
                
            bad_keywords = [
                'CRITICAL', 'WARNING', 'VULNERABLE', 'CVE-', 'Weak', 'Insecure', 'Expired',
                'Self-signed', 'non-trusted', 'untrusted', 'TLSv1.0', 'TLSv1.1'
            ]
            
            highlighted_lines = []
            for line in lines:
                is_bad = False
                line_upper = line.upper()
                for kw in bad_keywords:
                    if kw.upper() in line_upper:
                        is_bad = True
                        break
                        
                # Version Disclosure highlight on port lines
                if not is_bad and re.match(r'^\d+/(tcp|udp)\s+open', line.strip()):
                    v_match = re.search(r'^\d+/(tcp|udp)\s+open\s+[\w\-\/\.]+\s+(.*)$', line.strip())
                    if v_match:
                        v_part = v_match.group(2).strip()
                        if v_part and not v_part.startswith('|') and not v_part.startswith('_') and bool(re.search(r'\d', v_part)):
                            is_bad = True
                            
                if is_bad:
                    highlighted_lines.append(f'<span style="color: #ff5555; font-weight: bold;">{line}</span>')
                else:
                    highlighted_lines.append(line)
                    
            final_html = f"""<!DOCTYPE html>
<html>
<head>
<title>NMAP Automator Output - {ip}</title>
<style>
body {{ background-color: #0d1117; color: #c9d1d9; font-family: monospace; padding: 20px; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; line-height: 1.4; }}
</style>
</head>
<body>
<h2>NMAP Automator Scan Result for {ip}</h2>
<p style="color:#8b949e; font-size: 0.9em;">Command: {html_lib.escape(res['command'])}</p>
<hr style="border:1px solid #30363d; margin-bottom:20px;">
<pre>
{chr(10).join(highlighted_lines)}
</pre>
</body>
</html>"""
            
            output_io = io.BytesIO()
            output_io.write(final_html.encode('utf-8'))
            output_io.seek(0)
            
            return send_file(
                output_io,
                mimetype='text/html',
                as_attachment=True,
                download_name=f'nmap_automator_{ip}.html'
            )
            
    return jsonify({'error': 'Result not found for the specified Target'}), 404

def _filter_raw_lines(raw_output):
    escaped_output = html_lib.escape(raw_output or '')
    unwanted_prefixes = (
        'Stats:',
        'Starting Nmap',
        'Nmap done:',
        'Nmap scan report for',
        'Host is up'
    )
    lines = []
    for line in escaped_output.split('\n'):
        line_stripped = line.strip()
        if line_stripped.startswith(unwanted_prefixes):
            continue
        if 'Timing: About' in line_stripped or 'elapsed -' in line_stripped:
            continue
        lines.append(line)
    return lines


def _build_result_html(job_type, res):
    """Render a standalone HTML POC report for a single scan result."""
    ip = res['ip']
    safe_ip = re.sub(r'[^A-Za-z0-9._\-]', '_', ip)
    lines = _filter_raw_lines(res.get('raw_output', ''))
    cmd_escaped = html_lib.escape(res.get('command', ''))

    if job_type == 'port':
        title = f"Open Ports Scan - {ip}"
        heading = f"Open Ports Scan Result for {ip}"
        filename = f"open_ports_{safe_ip}.html"
        highlighted = [
            f'<span style="color: #58a6ff; font-weight: bold;">{line}</span>'
            if re.match(r'^\d+/tcp\s+open', line) else line
            for line in lines
        ]
    elif job_type == 'ip':
        title = f"IP Accessibility Scan - {ip}"
        heading = f"IP Accessibility Scan Result for {ip}"
        filename = f"ip_accessibility_{safe_ip}.html"
        highlighted = [
            f'<span style="color: #3fb950; font-weight: bold;">{line}</span>'
            if 'Host is up' in line else line
            for line in lines
        ]
    elif job_type == 'automator':
        title = f"NMAP Automator Output - {ip}"
        heading = f"NMAP Automator Scan Result for {ip}"
        filename = f"nmap_automator_{safe_ip}.html"
        bad_keywords = [
            'CRITICAL', 'WARNING', 'VULNERABLE', 'CVE-', 'Weak', 'Insecure', 'Expired',
            'Self-signed', 'non-trusted', 'untrusted', 'TLSv1.0', 'TLSv1.1'
        ]
        highlighted = []
        for line in lines:
            line_upper = line.upper()
            is_bad = any(kw.upper() in line_upper for kw in bad_keywords)
            if not is_bad and re.match(r'^\d+/(tcp|udp)\s+open', line.strip()):
                v_match = re.search(r'^\d+/(tcp|udp)\s+open\s+[\w\-\/\.]+\s+(.*)$', line.strip())
                if v_match:
                    v_part = v_match.group(2).strip()
                    if v_part and not v_part.startswith('|') and not v_part.startswith('_') and bool(re.search(r'\d', v_part)):
                        is_bad = True
            highlighted.append(f'<span style="color: #ff5555; font-weight: bold;">{line}</span>' if is_bad else line)
    else:
        port = res.get('port', '')
        safe_port = re.sub(r'[^A-Za-z0-9._\-]', '_', str(port))
        title = f"NMAP Output - {ip}:{port}"
        heading = f"NMAP Scan Result for {ip} (Port {port})"
        filename = f"nmap_raw_{safe_ip}_{safe_port}.html"
        findings = res.get('findings', '')
        bad_keywords = ['TLSv1.0', 'TLSv1.1']
        if 'Expired' in findings:
            bad_keywords.append('Not valid after:')
        if 'Self-signed' in findings or 'non-trusted' in findings:
            bad_keywords.extend(['Issuer:', 'Subject:'])
        bad_keywords.extend(re.findall(r'TLS_[A-Z0-9_]+WITH[A-Z0-9_]+', findings))
        highlighted = []
        for line in lines:
            is_bad = any(kw in line for kw in bad_keywords)
            if not is_bad and re.match(r'^\d+/(tcp|udp)\s+open', line):
                v_match = re.search(r'^\d+/(tcp|udp)\s+open\s+[\w\-\/\.]+\s+(.*)$', line)
                if v_match:
                    v_part = v_match.group(2).strip()
                    if v_part and not v_part.startswith('|') and not v_part.startswith('_') and bool(re.search(r'\d', v_part)):
                        is_bad = True
            highlighted.append(f'<span style="color: #ff5555; font-weight: bold;">{line}</span>' if is_bad else line)

    final_html = f"""<!DOCTYPE html>
<html>
<head>
<title>{html_lib.escape(title)}</title>
<style>
body {{ background-color: #0d1117; color: #c9d1d9; font-family: monospace; padding: 20px; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; line-height: 1.4; }}
</style>
</head>
<body>
<h2>{html_lib.escape(heading)}</h2>
<p style="color:#8b949e; font-size: 0.9em;">Command: {cmd_escaped}</p>
<hr style="border:1px solid #30363d; margin-bottom:20px;">
<pre>
{chr(10).join(highlighted)}
</pre>
</body>
</html>"""
    return filename, final_html


@app.route('/api/download_bulk_html/<job_id>', methods=['POST'])
@login_required
def download_bulk_html(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    data = request.get_json(silent=True) or {}
    selected_ids = set(data.get('target_ids') or [])
    job_type = job.get('type', 'service')

    lock = job.get('_lock')
    if lock:
        with lock:
            results = list(job.get('results', []))
    else:
        results = list(job.get('results', []))

    if selected_ids:
        results = [r for r in results if r.get('id') in selected_ids]

    if not results:
        return jsonify({'error': 'No matching scan results found to export.'}), 404

    if data.get('as_json'):
        files_payload = []
        used_names = {}
        for res in results:
            filename, html_content = _build_result_html(job_type, res)
            if filename in used_names:
                used_names[filename] += 1
                base, ext = os.path.splitext(filename)
                filename = f"{base}_{used_names[filename]}{ext}"
            else:
                used_names[filename] = 1
            files_payload.append({'name': filename, 'content': html_content})
        return jsonify({'files': files_payload})

    zip_buffer = io.BytesIO()
    used_names = {}
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        for res in results:
            filename, html_content = _build_result_html(job_type, res)
            if filename in used_names:
                used_names[filename] += 1
                base, ext = os.path.splitext(filename)
                filename = f"{base}_{used_names[filename]}{ext}"
            else:
                used_names[filename] = 1
            zf.writestr(filename, html_content.encode('utf-8'))

    zip_buffer.seek(0)
    return send_file(
        zip_buffer,
        mimetype='application/zip',
        as_attachment=True,
        download_name=f'nmap_html_pocs_{job_id[:8]}.zip'
    )


load_saved_jobs()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
