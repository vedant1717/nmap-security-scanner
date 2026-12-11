import os
import csv
import json
import uuid
import io
import time
import threading
import re
import zipfile
from urllib.parse import urlparse
from functools import wraps
from flask import Flask, request, jsonify, render_template, send_file, session, redirect, url_for, flash
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash
from scanner import scan_ip, scan_all_ports, scan_ip_accessibility, scan_nmap_automator, scan_gobuster_dirs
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
_prev_net_bytes = None
_net_lock = threading.Lock()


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

    daemons = []
    now = time.time()
    running_jobs = [j for j in list(scan_jobs.values()) if j.get('status') == 'running']
    for j in running_jobs:
        lock = j.get('_lock')
        if lock:
            with lock:
                items = list(j.get('active_targets', {}).values())
        else:
            items = list(j.get('active_targets', {}).values())
        for ctx in items:
            proc = ctx.get('current_process')
            pid = proc.pid if proc is not None else None
            elapsed = int(now - ctx.get('start_time', now))
            paused = bool(ctx.get('paused'))
            if paused:
                health = 'paused'
            elif elapsed > 180:
                health = 'critical'
            elif elapsed > 60:
                health = 'warning'
            else:
                health = 'healthy'
            daemons.append({
                'pid': pid,
                'target': ctx.get('target', ''),
                'type': j.get('type', 'service'),
                'elapsed': elapsed,
                'health': health,
            })

    # Network throughput (KB/s)
    global _prev_net_bytes
    rx_kbps = 0.0
    tx_kbps = 0.0
    rx_total_mb = 0.0
    tx_total_mb = 0.0
    try:
        rx_bytes, tx_bytes = None, None
        if os.name == 'nt':
            import subprocess
            out = subprocess.check_output(['netstat', '-e'], text=True, timeout=2)
            for line in out.splitlines():
                if line.strip().startswith('Bytes'):
                    parts = line.split()
                    if len(parts) >= 3:
                        rx_bytes = int(parts[1])
                        tx_bytes = int(parts[2])
                    break
        else:
            with open('/proc/net/dev', 'r', encoding='utf-8') as f:
                rx_sum, tx_sum = 0, 0
                for line in f.readlines()[2:]:
                    if ':' not in line:
                        continue
                    iface, rest = line.split(':', 1)
                    if iface.strip() == 'lo':
                        continue
                    cols = rest.split()
                    if len(cols) >= 9:
                        rx_sum += int(cols[0])
                        tx_sum += int(cols[8])
                rx_bytes, tx_bytes = rx_sum, tx_sum

        if rx_bytes is not None and tx_bytes is not None:
            rx_total_mb = round(rx_bytes / (1024 * 1024), 1)
            tx_total_mb = round(tx_bytes / (1024 * 1024), 1)
            with _net_lock:
                if _prev_net_bytes is not None:
                    prev_rx, prev_tx, prev_t = _prev_net_bytes
                    dt = max(0.2, now - prev_t)
                    rx_kbps = round(max(0.0, (rx_bytes - prev_rx) / 1024.0 / dt), 1)
                    tx_kbps = round(max(0.0, (tx_bytes - prev_tx) / 1024.0 / dt), 1)
                _prev_net_bytes = (rx_bytes, tx_bytes, now)
    except Exception:
        pass

    # Scan speed & ETA across active jobs (or latest job)
    total_targets = sum(j.get('total', 0) for j in running_jobs)
    completed_targets = sum(j.get('completed', 0) for j in running_jobs)
    remaining_targets = max(0, total_targets - completed_targets)
    targets_per_min = 0.0
    eta_seconds = None
    if running_jobs and completed_targets > 0:
        earliest_start = min(j.get('created_at', now) for j in running_jobs)
        elapsed_mins = max(0.05, (now - earliest_start) / 60.0)
        targets_per_min = round(completed_targets / elapsed_mins, 1)
        if targets_per_min > 0:
            eta_seconds = int((remaining_targets / targets_per_min) * 60)

    # Live findings summary across running jobs (fallback to most recent job)
    summary_jobs = running_jobs if running_jobs else sorted(
        scan_jobs.values(), key=lambda x: x.get('updated_at', x.get('created_at', 0)), reverse=True
    )[:1]
    findings_summary = {
        'accessible_clean': 0,
        'open_ports': 0,
        'dns_failed': 0,
        'critical': 0,
        'aborted_skipped': 0,
    }
    for j in summary_jobs:
        lock = j.get('_lock')
        if lock:
            with lock:
                res_list = list(j.get('results', []))
        else:
            res_list = list(j.get('results', []))
        for r in res_list:
            text_blob = " ".join(str(r.get(k, '')) for k in ('service', 'findings', 'open_ports', 'accessibility'))
            upper_blob = text_blob.upper()
            if 'ABORTED' in upper_blob or 'SKIPPED' in upper_blob:
                findings_summary['aborted_skipped'] += 1
            elif 'FAILED TO RESOLVE' in upper_blob or 'DNS RESOLUTION FAILED' in upper_blob:
                findings_summary['dns_failed'] += 1
            elif any(k in upper_blob for k in ('CRITICAL', 'VULNERABLE', 'CVE-', 'EXPIRED')):
                findings_summary['critical'] += 1
            elif r.get('open_ports') and 'NO OPEN PORTS' not in upper_blob and 'DOWN' not in upper_blob and 'ERROR' not in upper_blob:
                findings_summary['open_ports'] += 1
            elif 'ACCESSIBLE' in upper_blob or 'NO ISSUES FOUND' in upper_blob:
                findings_summary['accessible_clean'] += 1

    return {
        'cpu_percent': cpu_percent,
        'ram_percent': ram_percent,
        'ram_used_gb': ram_used_gb,
        'ram_total_gb': ram_total_gb,
        'cpu_cores': cpu_cores,
        'active_scans': len(daemons),
        'daemons': daemons,
        'network': {
            'rx_kbps': rx_kbps,
            'tx_kbps': tx_kbps,
            'rx_total_mb': rx_total_mb,
            'tx_total_mb': tx_total_mb,
        },
        'speed_eta': {
            'completed': completed_targets,
            'total': total_targets,
            'remaining': remaining_targets,
            'targets_per_min': targets_per_min,
            'eta_seconds': eta_seconds,
        },
        'findings_summary': findings_summary,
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


def clean_url_domain(raw_url):
    """Strip http/https, paths, query strings, and ports to extract a clean domain/host for Nmap."""
    if not raw_url:
        return ''
    val = str(raw_url).strip()
    if not val:
        return ''
    if '://' not in val:
        val_for_parse = 'http://' + val
    else:
        val_for_parse = val
    try:
        parsed = urlparse(val_for_parse)
        host = parsed.hostname or ''
        if host:
            return host.strip().lower()
    except Exception:
        pass
    # Fallback: strip scheme and path manually
    val = re.sub(r'^https?://', '', val, flags=re.IGNORECASE)
    val = val.split('/')[0].split('?')[0].split('#')[0].split(':')[0].strip().lower()
    return val


def _extract_targets_from_rows(rows, ip_idx, url_idx, port_idx, req_id, require_port, default_ports):
    """Extract deduplicated IP and URL targets, linking matching IPs and URLs."""
    ip_to_urls = {}
    url_to_ips = {}
    ordered_entries = []  # list of ('ip'|'url', host, port)
    seen_keys = set()

    for row in rows:
        raw_ip = str(row[ip_idx]).strip() if (ip_idx is not None and ip_idx < len(row) and row[ip_idx] is not None) else ''
        raw_url = str(row[url_idx]).strip() if (url_idx is not None and url_idx < len(row) and row[url_idx] is not None) else ''
        domain = clean_url_domain(raw_url)

        port_val = ''
        if require_port:
            if port_idx is not None and port_idx < len(row) and row[port_idx] is not None:
                port_val = str(row[port_idx]).strip()
            if not port_val:
                port_val = default_ports or '443'

        if raw_ip and domain:
            ip_to_urls.setdefault(raw_ip, [])
            if domain not in ip_to_urls[raw_ip]:
                ip_to_urls[raw_ip].append(domain)
            url_to_ips.setdefault(domain, [])
            if raw_ip not in url_to_ips[domain]:
                url_to_ips[domain].append(raw_ip)

        if raw_ip:
            key = ('ip', raw_ip, port_val if require_port else '')
            if key not in seen_keys:
                seen_keys.add(key)
                ordered_entries.append(('ip', raw_ip, port_val))

        if domain and domain != raw_ip.lower():
            key = ('url', domain, port_val if require_port else '')
            if key not in seen_keys:
                seen_keys.add(key)
                ordered_entries.append(('url', domain, port_val))

    targets = []
    for kind, host, port_val in ordered_entries:
        linked_info = ''
        if kind == 'ip' and host in ip_to_urls:
            linked_info = f"For URL(s): {', '.join(ip_to_urls[host])}"
        elif kind == 'url' and host in url_to_ips:
            linked_info = f"IP: {', '.join(url_to_ips[host])}"

        item = {'ip': host, 'request_id': req_id, 'linked_info': linked_info}
        if require_port:
            item['port'] = port_val
        targets.append(item)
    return targets


def parse_uploaded_targets(filepath, require_port=False, default_ports='443'):
    """Parse targets from a CSV or multi-sheet Excel (.xlsx) file.
    Only IP and URL (and Port for service scans) columns are considered; duplicates are removed
    and matching IP <-> URL relationships are linked.
    """
    ext = os.path.splitext(filepath)[1].lower()
    targets = []

    if ext == '.xlsx':
        import openpyxl
        wb = openpyxl.load_workbook(filepath, read_only=True, data_only=True)
        try:
            for sheet_name in wb.sheetnames:
                ws = wb[sheet_name]
                rows_iter = ws.iter_rows(values_only=True)
                header = next(rows_iter, None)
                if not header:
                    continue
                headers = [str(h).strip() if h is not None else '' for h in header]
                ip_idx = next((i for i, h in enumerate(headers) if h.lower() == 'ip' or 'ip' in h.lower()), None)
                url_idx = next((i for i, h in enumerate(headers) if h.lower() == 'url' or 'url' in h.lower() or 'domain' in h.lower()), None)
                port_idx = next((i for i, h in enumerate(headers) if 'port' in h.lower()), None)
                if ip_idx is None and url_idx is None:
                    continue
                req_id = sheet_name.strip()
                sheet_rows = [row for row in rows_iter if row]
                targets.extend(_extract_targets_from_rows(
                    sheet_rows, ip_idx, url_idx, port_idx, req_id, require_port, default_ports
                ))
        finally:
            wb.close()
        return targets

    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header:
            return []
        headers = [h.strip() for h in header]
        ip_idx = next((i for i, h in enumerate(headers) if h.lower() == 'ip' or 'ip' in h.lower()), None)
        url_idx = next((i for i, h in enumerate(headers) if h.lower() == 'url' or 'url' in h.lower() or 'domain' in h.lower()), None)
        port_idx = next((i for i, h in enumerate(headers) if 'port' in h.lower()), None)
        if ip_idx is None and url_idx is None:
            return []
        targets.extend(_extract_targets_from_rows(
            list(reader), ip_idx, url_idx, port_idx, '', require_port, default_ports
        ))
    return targets


def run_parallel_job(job_id, targets, scan_fn, result_builder, target_key_fn, resume=False):
    """Execute target scans in parallel up to job['concurrency'] workers."""
    job = scan_jobs[job_id]
    lock = job['_lock']

    if not resume:
        with lock:
            def _make_label(t):
                base = target_key_fn(t)
                req_id = t.get('request_id', '')
                linked = t.get('linked_info', '')
                parts = []
                if req_id:
                    parts.append(f"[{req_id}]")
                parts.append(base)
                if linked:
                    parts.append(f"({linked})")
                return " ".join(parts)
            job['upcoming_targets'] = [
                {'id': f"t{idx}", 'label': _make_label(t), 'target': t}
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
                        formatted['request_id'] = target.get('request_id', '')
                        formatted['linked_info'] = target.get('linked_info', '')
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

@app.route('/gobuster')
@login_required
def gobuster_scan_page():
    return render_template('gobuster_scan.html')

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
            return jsonify({'error': 'Please upload a CSV/Excel file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith(('.csv', '.xlsx')):
            return jsonify({'error': 'Invalid file format. Please upload a .csv or .xlsx file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            targets = parse_uploaded_targets(filepath, require_port=True, default_ports=default_ports)
        except Exception as e:
            return jsonify({'error': f"Failed to parse file: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" (and "Port") columns in uploaded file.'}), 400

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
            return jsonify({'error': 'Please upload a CSV/Excel file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith(('.csv', '.xlsx')):
            return jsonify({'error': 'Invalid file format. Please upload a .csv or .xlsx file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            targets = parse_uploaded_targets(filepath, require_port=False)
        except Exception as e:
            return jsonify({'error': f"Failed to parse file: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in uploaded file.'}), 400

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
            return jsonify({'error': 'Please upload a CSV/Excel file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith(('.csv', '.xlsx')):
            return jsonify({'error': 'Invalid file format. Please upload a .csv or .xlsx file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            targets = parse_uploaded_targets(filepath, require_port=False)
        except Exception as e:
            return jsonify({'error': f"Failed to parse file: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in uploaded file.'}), 400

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
            return jsonify({'error': 'Please upload a CSV/Excel file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith(('.csv', '.xlsx')):
            return jsonify({'error': 'Invalid file format. Please upload a .csv or .xlsx file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            targets = parse_uploaded_targets(filepath, require_port=False)
        except Exception as e:
            return jsonify({'error': f"Failed to parse file: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" column in uploaded file.'}), 400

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

@app.route('/api/suggest_wordlists', methods=['POST'])
@login_required
def suggest_gobuster_wordlists():
    """Analyze target hostnames/URLs and quick HTTP headers to recommend optimal Gobuster wordlists."""
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    if targets_text:
        targets = [t['ip'] for t in parse_ip_targets(targets_text)]
    elif 'file' in request.files and request.files['file'].filename:
        f = request.files['file']
        fname = secure_filename(f.filename)
        fpath = os.path.join(app.config['UPLOAD_FOLDER'], f"preview_{uuid.uuid4().hex[:8]}_{fname}")
        f.save(fpath)
        try:
            parsed = parse_uploaded_targets(fpath, require_port=False)
            targets = [t['ip'] for t in parsed]
        finally:
            try:
                os.remove(fpath)
            except Exception:
                pass

    if not targets:
        return jsonify({'error': 'Provide targets to analyze.'}), 400

    recommended = []
    reasons = []
    suggested_exts = set()

    def add_wl(name, reason):
        if name not in recommended:
            recommended.append(name)
        if reason and reason not in reasons:
            reasons.append(reason)

    joined = " ".join(targets).lower()
    if any(k in joined for k in ('api', 'graphql', 'rest', 'swagger', 'gateway', 'service', 'v1', 'v2')):
        add_wl('seclists_api_endpoints.txt', 'API/service keywords detected in target names -> added SecLists API Endpoints')

    if any(k in joined for k in ('admin', 'portal', 'auth', 'sso', 'login', 'dev', 'staging', 'uat', 'internal')):
        add_wl('seclists_quickhits.txt', 'Admin/internal/staging keywords detected -> added SecLists QuickHits')

    # Quick non-blocking HTTP fingerprint on up to 3 sample targets
    import requests as req_lib
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    for raw_t in targets[:3]:
        probe_url = raw_t if raw_t.startswith(('http://', 'https://')) else f"https://{raw_t}"
        try:
            resp = req_lib.get(probe_url, timeout=1.5, verify=False, allow_redirects=True)
            srv = (resp.headers.get('Server') or '').lower()
            xpb = (resp.headers.get('X-Powered-By') or '').lower()
            ctype = (resp.headers.get('Content-Type') or '').lower()
            body_head = (resp.text or '')[:1500].lower()

            if 'application/json' in ctype or 'openapi' in body_head or 'swagger' in body_head:
                add_wl('seclists_api_endpoints.txt', f'{raw_t} returned JSON/OpenAPI hints -> added SecLists API Endpoints')
            if 'php' in xpb or 'wp-content' in body_head or 'wordpress' in body_head:
                suggested_exts.update(['php', 'html', 'txt'])
                add_wl('seclists_quickhits.txt', f'{raw_t} detected PHP/WordPress -> added QuickHits & .php,.html,.txt')
            if 'iis' in srv or 'asp.net' in xpb:
                suggested_exts.update(['aspx', 'asp', 'config', 'txt'])
                add_wl('seclists_quickhits.txt', f'{raw_t} detected IIS/ASP.NET -> added QuickHits & .aspx,.asp,.config')
            if 'express' in xpb or 'next' in body_head or 'nginx' in srv:
                add_wl('seclists_common.txt', f'{raw_t} web stack ({srv or xpb}) -> added SecLists Common')
        except Exception:
            continue

    if len(targets) >= 10:
        add_wl('common_dirs.txt', f'{len(targets)} targets in batch -> included Fast Security Paths for speed')
        if 'seclists_common.txt' not in recommended:
            add_wl('seclists_common.txt', 'Balanced coverage with SecLists Common')
    elif len(targets) <= 3:
        add_wl('seclists_common.txt', 'Standard coverage with SecLists Common')
        add_wl('seclists_raft_small_dirs.txt', f'Small target count ({len(targets)}) -> added Raft Small Dirs for deep discovery')
    else:
        add_wl('seclists_common.txt', 'Balanced coverage with SecLists Common')
        add_wl('seclists_quickhits.txt', 'High-value sensitive path coverage with SecLists QuickHits')

    return jsonify({
        'recommended': recommended,
        'reasons': reasons,
        'suggested_extensions': ",".join(sorted(suggested_exts)),
        'targets_analyzed': len(targets),
    })


@app.route('/api/upload_gobuster', methods=['POST'])
@login_required
def upload_gobuster():
    targets = []
    targets_text = request.form.get('targets_text', '').strip()
    concurrency = parse_concurrency(request.form.get('concurrency', 1))
    extensions = request.form.get('extensions', '').strip()
    status_codes = request.form.get('status_codes', '200,204,301,302,307,401,403').strip()
    recursive = request.form.get('recursive', 'false').lower() == 'true'
    try:
        max_depth = max(1, min(int(request.form.get('max_depth', 2)), 4))
    except (TypeError, ValueError):
        max_depth = 2
    try:
        threads = max(1, min(int(request.form.get('threads', 10)), 40))
    except (TypeError, ValueError):
        threads = 10

    wordlist_paths = []
    for wf in request.files.getlist('wordlist_file'):
        if wf and wf.filename:
            wname = secure_filename(f"wl_{uuid.uuid4().hex[:8]}_{wf.filename}")
            wpath = os.path.join(app.config['UPLOAD_FOLDER'], wname)
            wf.save(wpath)
            wordlist_paths.append(wpath)

    presets = request.form.getlist('wordlist_presets')
    if not presets and request.form.get('wordlist_preset'):
        presets = [request.form.get('wordlist_preset')]
    wordlists_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wordlists')
    for p in presets:
        preset_name = secure_filename(p)
        preset_candidate = os.path.join(wordlists_dir, preset_name)
        if os.path.isfile(preset_candidate) and preset_candidate not in wordlist_paths:
            wordlist_paths.append(preset_candidate)

    if not wordlist_paths:
        default_wl = os.path.join(wordlists_dir, 'seclists_common.txt')
        if os.path.isfile(default_wl):
            wordlist_paths.append(default_wl)
    wordlist_path = wordlist_paths

    if targets_text:
        targets = parse_ip_targets(targets_text)
        if not targets:
            return jsonify({'error': 'No valid IP or URL targets provided.'}), 400
    else:
        if 'file' not in request.files:
            return jsonify({'error': 'Please upload a CSV/Excel file or enter targets manually.'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith(('.csv', '.xlsx')):
            return jsonify({'error': 'Invalid file format. Please upload a .csv or .xlsx file.'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)

        try:
            targets = parse_uploaded_targets(filepath, require_port=False)
        except Exception as e:
            return jsonify({'error': f"Failed to parse file: {str(e)}"}), 400

        if not targets:
            return jsonify({'error': 'Could not find "IP" or "URL" column in uploaded file.'}), 400

    job_id = str(uuid.uuid4())
    scan_jobs[job_id] = {
        'job_id': job_id,
        'type': 'gobuster',
        'status': 'running',
        'total': len(targets),
        'completed': 0,
        'results': [],
        'wordlist_path': wordlist_path,
        'extensions': extensions,
        'threads': threads,
        'status_codes': status_codes,
        'recursive': recursive,
        'max_depth': max_depth,
        'concurrency': concurrency,
        'created_at': time.time(),
        'active_targets': {},
        '_lock': threading.Lock(),
    }

    thread = threading.Thread(
        target=process_gobuster_scans,
        args=(job_id, targets, wordlist_path, extensions, threads, status_codes, recursive, max_depth)
    )
    thread.start()

    return jsonify({'job_id': job_id, 'concurrency': concurrency, 'message': 'Gobuster directory scan started successfully'})


def process_gobuster_scans(job_id, targets, wordlist_path='', extensions='', threads=10, status_codes='200,204,301,302,307,401,403', recursive=False, max_depth=2, resume=False):
    run_parallel_job(
        job_id,
        targets,
        scan_fn=lambda target, job, ctx: scan_gobuster_dirs(
            target['ip'],
            wordlist_path=wordlist_path,
            extensions=extensions,
            threads=threads,
            status_codes=status_codes,
            recursive=recursive,
            max_depth=max_depth,
            job=job,
            target_ctx=ctx,
        ),
        result_builder=lambda target, result: {
            'ip': target['ip'],
            'accessible_dirs': result['accessible_dirs'],
            'total_found': result.get('total_found', 0),
            'base_url': result.get('base_url', ''),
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
                    'request_id': ctx.get('target_obj', {}).get('request_id', ''),
                    'paused': bool(ctx.get('paused')),
                    'elapsed': int(now - ctx['start_time']),
                }
                for key, ctx in job.get('active_targets', {}).items()
            ]
            upcoming_targets = [
                {
                    'id': item['id'],
                    'target': item['label'],
                    'request_id': item.get('target', {}).get('request_id', ''),
                }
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
    elif job_type == 'gobuster':
        thread = threading.Thread(
            target=process_gobuster_scans,
            args=(job_id, [], job.get('wordlist_path', ''), job.get('extensions', ''), job.get('threads', 10), job.get('status_codes', '200,204,301,302,307,401,403'), job.get('recursive', False), job.get('max_depth', 2), True)
        )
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

MODULE_NAMES = {
    'service': 'Service_SSL',
    'port': 'Open_Ports',
    'ip': 'IP_Accessibility',
    'automator': 'Nmap_Automator',
    'gobuster': 'Gobuster',
}


def _safe_req_id(req_id):
    return re.sub(r'[^A-Za-z0-9_\-]', '_', str(req_id or '').strip()).strip('_')


def _send_csv_reports(job, job_type, headers, row_builder):
    """Export CSV report(s), separated per Request ID using <ReqID>_<Module>.csv naming."""
    module_name = MODULE_NAMES.get(job_type, 'Scan')
    req_filter = request.args.get('request_id', '').strip()

    lock = job.get('_lock')
    if lock:
        with lock:
            results = list(job.get('results', []))
    else:
        results = list(job.get('results', []))

    if req_filter:
        results = [r for r in results if (r.get('request_id') or '') == req_filter]

    if not results:
        return jsonify({'error': 'No results found to export'}), 404

    groups = {}
    group_order = []
    for res in results:
        req_id = (res.get('request_id') or '').strip()
        if req_id not in groups:
            groups[req_id] = []
            group_order.append(req_id)
        groups[req_id].append(res)

    if len(group_order) == 1:
        req_id = group_order[0]
        si = io.StringIO()
        writer = csv.writer(si)
        writer.writerow(headers)
        for res in groups[req_id]:
            writer.writerow(row_builder(res))
        output = io.BytesIO()
        output.write(si.getvalue().encode('utf-8'))
        output.seek(0)
        safe_req = _safe_req_id(req_id)
        dl_name = f"{safe_req}_{module_name}.csv" if safe_req else f"{module_name}_Report.csv"
        return send_file(output, mimetype='text/csv', as_attachment=True, download_name=dl_name)

    zip_buffer = io.BytesIO()
    used_names = {}
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        for req_id in group_order:
            si = io.StringIO()
            writer = csv.writer(si)
            writer.writerow(headers)
            for res in groups[req_id]:
                writer.writerow(row_builder(res))
            safe_req = _safe_req_id(req_id) or 'General'
            fname = f"{safe_req}_{module_name}.csv"
            if fname in used_names:
                used_names[fname] += 1
                fname = f"{safe_req}_{module_name}_{used_names[fname]}.csv"
            else:
                used_names[fname] = 1
            zf.writestr(fname, si.getvalue().encode('utf-8'))

    zip_buffer.seek(0)
    return send_file(
        zip_buffer,
        mimetype='application/zip',
        as_attachment=True,
        download_name=f"{module_name}_CSV_Reports.zip"
    )


@app.route('/api/download/<job_id>', methods=['GET'])
@login_required
def download_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404

    return _send_csv_reports(
        job,
        'service',
        ['Request ID', 'IP/URL', 'Port', 'Linked Info', 'Service', 'Version', 'Findings', 'Recommendation'],
        lambda res: [
            res.get('request_id', ''),
            res['ip'],
            res['port'],
            res.get('linked_info', ''),
            res['service'],
            res['version'],
            res['findings'],
            res['recommendation'],
        ],
    )

@app.route('/api/download_ports/<job_id>', methods=['GET'])
@login_required
def download_ports_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404

    return _send_csv_reports(
        job,
        'port',
        ['Request ID', 'IP/URL', 'Linked Info', 'Open Ports'],
        lambda res: [res.get('request_id', ''), res['ip'], res.get('linked_info', ''), res['open_ports']],
    )

@app.route('/api/download_ip/<job_id>', methods=['GET'])
@login_required
def download_ip_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404

    return _send_csv_reports(
        job,
        'ip',
        ['Request ID', 'IP/URL', 'Linked Info', 'Accessibility'],
        lambda res: [res.get('request_id', ''), res['ip'], res.get('linked_info', ''), res['accessibility']],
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

    return _send_csv_reports(
        job,
        'automator',
        ['Request ID', 'IP/URL', 'Linked Info', 'Open Ports', 'Findings'],
        lambda res: [res.get('request_id', ''), res['ip'], res.get('linked_info', ''), res['open_ports'], res['findings']],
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
    elif job_type == 'gobuster':
        title = f"Gobuster Directory Scan - {ip}"
        heading = f"Gobuster Directory Scan Result for {ip}"
        filename = f"gobuster_{safe_ip}.html"
        highlighted = []
        for line in lines:
            if '(Status: 200)' in line or '(Status: 204)' in line:
                highlighted.append(f'<span style="color: #34d399; font-weight: bold;">{line}</span>')
            elif '(Status: 301)' in line or '(Status: 302)' in line or '(Status: 307)' in line or '(Status: 401)' in line or '(Status: 403)' in line:
                highlighted.append(f'<span style="color: #58a6ff; font-weight: bold;">{line}</span>')
            elif 'CRITICAL' in line or 'ERROR:' in line:
                highlighted.append(f'<span style="color: #ff5555; font-weight: bold;">{line}</span>')
            else:
                highlighted.append(line)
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

    linked_info = res.get('linked_info', '')
    linked_html = f'<p style="color:#58a6ff; font-size: 0.9em;">Linked: {html_lib.escape(linked_info)}</p>' if linked_info else ''
    req_id = _safe_req_id(res.get('request_id', ''))
    mod_name = MODULE_NAMES.get(job_type, 'Scan')
    if req_id:
        safe_port_suffix = f"_{re.sub(r'[^A-Za-z0-9._\\-]', '_', str(res.get('port', '')))}" if (job_type == 'service' and res.get('port')) else ''
        filename = f"{req_id}_{mod_name}_{safe_ip}{safe_port_suffix}.html"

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
{linked_html}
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
            req_id = res.get('request_id', '')
            dedupe_key = f"{req_id}::{filename}"
            if dedupe_key in used_names:
                used_names[dedupe_key] += 1
                base, ext = os.path.splitext(filename)
                filename = f"{base}_{used_names[dedupe_key]}{ext}"
            else:
                used_names[dedupe_key] = 1
            files_payload.append({
                'name': filename,
                'content': html_content,
                'request_id': req_id,
            })
        return jsonify({'files': files_payload, 'module_name': MODULE_NAMES.get(job_type, 'Scan')})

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


@app.route('/api/download_gobuster/<job_id>', methods=['GET'])
@login_required
def download_gobuster_report(job_id):
    job = scan_jobs.get(job_id)
    if not job or job['status'] != 'completed':
        return jsonify({'error': 'Job not ready or not found'}), 404

    return _send_csv_reports(
        job,
        'gobuster',
        ['Request ID', 'Target', 'Linked Info', 'Total Found', 'Accessible Directories', 'Findings'],
        lambda res: [
            res.get('request_id', ''),
            res['ip'],
            res.get('linked_info', ''),
            res.get('total_found', 0),
            res.get('accessible_dirs', ''),
            res.get('findings', ''),
        ],
    )


@app.route('/api/download_gobuster_raw/<job_id>/<path:ip>', methods=['GET'])
@login_required
def download_gobuster_raw(job_id, ip):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    for res in job['results']:
        if res['ip'] == ip:
            filename, final_html = _build_result_html('gobuster', res)
            output_io = io.BytesIO()
            output_io.write(final_html.encode('utf-8'))
            output_io.seek(0)
            return send_file(
                output_io,
                mimetype='text/html',
                as_attachment=True,
                download_name=filename
            )

    return jsonify({'error': 'Result not found for the specified Target'}), 404


@app.route('/api/send_to_service/<job_id>', methods=['POST'])
@login_required
def send_ports_to_service(job_id):
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({'error': 'Job not found'}), 404

    data = request.get_json(silent=True) or {}
    selected_ids = set(data.get('target_ids') or [])

    lock = job.get('_lock')
    if lock:
        with lock:
            results = list(job.get('results', []))
    else:
        results = list(job.get('results', []))

    if selected_ids:
        results = [r for r in results if r.get('id') in selected_ids]

    targets = []
    for res in results:
        raw_ports = str(res.get('open_ports', '')).strip()
        if not raw_ports or any(x in raw_ports for x in ('No open ports', 'Error', 'Host down', 'aborted', 'Skipped', 'Failed to resolve')):
            continue
        ports_clean = ",".join(p.strip() for p in raw_ports.split(',') if p.strip().isdigit())
        if not ports_clean:
            continue
        targets.append({
            'ip': res['ip'],
            'port': ports_clean,
            'request_id': res.get('request_id', ''),
            'linked_info': res.get('linked_info', ''),
        })

    if not targets:
        return jsonify({'error': 'No targets with open ports found to forward to Service & SSL Scan.'}), 400

    concurrency = parse_concurrency(data.get('concurrency', job.get('concurrency', 3)), default=3)
    new_job_id = str(uuid.uuid4())
    scan_jobs[new_job_id] = {
        'job_id': new_job_id,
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

    thread = threading.Thread(target=process_scans, args=(new_job_id, targets))
    thread.start()

    return jsonify({
        'job_id': new_job_id,
        'targets_count': len(targets),
        'concurrency': concurrency,
        'message': f'Forwarded {len(targets)} target(s) to Service & SSL Scan'
    })


load_saved_jobs()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
