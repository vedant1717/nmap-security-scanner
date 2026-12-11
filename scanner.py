import subprocess
import re
import time
import requests
import os
import signal
import uuid
import threading
from datetime import datetime

CIPHER_CACHE = {}

def get_cipher_security(cipher):
    if cipher in CIPHER_CACHE:
        return CIPHER_CACHE[cipher]
        
    try:
        url = f"https://ciphersuite.info/api/cs/{cipher}/"
        resp = requests.get(url, timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if cipher in data:
                security = data[cipher].get('security', 'unknown')
                CIPHER_CACHE[cipher] = security
                return security
    except Exception:
        pass
        
    CIPHER_CACHE[cipher] = 'unknown'
    return 'unknown'

def generate_recommendations(findings, version="Unknown", secure_ciphers=None):
    if not findings or findings == ['Port closed or host down']:
        return "It is recommended to verify if the service is intended to be accessible."
    
    recs = []
    findings_str = " ".join(findings).lower()
    
    if 'expired' in findings_str:
        recs.append("renew the SSL certificate immediately")
    if 'untrusted' in findings_str or 'self-signed' in findings_str:
        recs.append("install a certificate from a trusted public Certificate Authority")
    if 'tlsv1.0' in findings_str or 'tlsv1.1' in findings_str or 'outdated' in findings_str:
        recs.append("disable outdated TLS 1.0/1.1 protocols and mandate TLS 1.2 or higher")
    if 'weak' in findings_str or 'insecure' in findings_str or 'deprecated' in findings_str:
        if secure_ciphers:
            recs.append(f"disable the identified weak/insecure ciphers and configure the server to prioritize your secure suites such as {', '.join(secure_ciphers)}")
        else:
            recs.append("disable the identified weak/insecure ciphers and upgrade to standard securely recommended ciphers (e.g., TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256)")
    
    if version and version != 'Unknown' and version != 'N/A':
        recs.append("obscure software version banners to prevent fingerprinting by attackers")
        
    if recs:
        return "It is recommended to " + ", and to ".join(recs) + "."
    return "It is recommended to maintain the current secure configuration."

def _set_process_paused(process, paused):
    """Suspend or resume a running subprocess across Windows and POSIX."""
    try:
        if os.name == 'nt':
            import ctypes
            PROCESS_SUSPEND_RESUME = 0x0800
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, process.pid)
            if handle:
                try:
                    if paused:
                        ctypes.windll.ntdll.NtSuspendProcess(handle)
                    else:
                        ctypes.windll.ntdll.NtResumeProcess(handle)
                finally:
                    ctypes.windll.kernel32.CloseHandle(handle)
        else:
            os.kill(process.pid, signal.SIGSTOP if paused else signal.SIGCONT)
    except Exception:
        pass


def _run_nmap_process(cmd, job=None, target_ctx=None, stdin_devnull=False):
    """Execute a subprocess command while streaming output and honoring job/target controls."""
    popen_kwargs = {
        'stdout': subprocess.PIPE,
        'stderr': subprocess.STDOUT,
        'text': True,
    }
    if stdin_devnull:
        popen_kwargs['stdin'] = subprocess.DEVNULL

    process = subprocess.Popen(cmd, **popen_kwargs)
    output_buffer = []
    ctx = target_ctx if target_ctx is not None else job
    is_suspended = False

    if ctx is not None:
        ctx['current_process'] = process
        ctx['live_output'] = ''

    def reader():
        for line in process.stdout:
            output_buffer.append(line)
            if ctx is not None:
                ctx['live_output'] += line

    reader_thread = threading.Thread(target=reader)
    reader_thread.daemon = True
    reader_thread.start()

    while process.poll() is None:
        if job is not None and job.get('status') == 'aborted':
            if is_suspended:
                _set_process_paused(process, False)
            process.kill()
            return 'aborted', ''
        if ctx is not None and ctx.get('abort_current'):
            if is_suspended:
                _set_process_paused(process, False)
            process.kill()
            ctx['abort_current'] = False
            return 'aborted', ''
        if ctx is not None and ctx.get('skip_current'):
            if is_suspended:
                _set_process_paused(process, False)
            process.kill()
            ctx['skip_current'] = False
            return 'skipped', ''
        if ctx is not None and ctx.get('restart_current'):
            if is_suspended:
                _set_process_paused(process, False)
            process.kill()
            ctx['restart_current'] = False
            ctx['restarted'] = True
            return 'restarted', ''
        if ctx is not None:
            want_paused = bool(ctx.get('paused')) or (job is not None and job.get('status') == 'paused')
            if want_paused and not is_suspended:
                _set_process_paused(process, True)
                is_suspended = True
            elif not want_paused and is_suspended:
                _set_process_paused(process, False)
                is_suspended = False
        time.sleep(0.4)

    reader_thread.join()
    return 'ok', "".join(output_buffer)


def scan_ip(ip, port, job=None, target_ctx=None):
    sanitized_port = re.sub(r'[^0-9,\-]', '', str(port))
    sanitized_port = re.sub(r',+', ',', sanitized_port).strip(',')
    if not sanitized_port:
        sanitized_port = "1-65535"
        
    cmd = ["nmap", "-sV", "-Pn", "--script", "ssl-cert,ssl-enum-ciphers", "-p", sanitized_port, "--stats-every", "3s", ip]
    command_str = " ".join(cmd)
    
    try:
        state, output = _run_nmap_process(cmd, job=job, target_ctx=target_ctx)
        if state == 'aborted':
            return {
                'service': 'Aborted',
                'version': 'N/A',
                'findings': ['Scan aborted by user'],
                'recommendation': 'N/A',
                'raw_output': 'Process deliberately killed mid-scan.',
                'command': command_str
            }
        if state == 'skipped':
            return {
                'service': 'Skipped',
                'version': 'N/A',
                'findings': ['Manually skipped by user'],
                'recommendation': 'N/A',
                'raw_output': 'Scan skipped per user request.',
                'command': command_str
            }
        if state == 'restarted':
            return None
        
        if "Failed to resolve" in output:
            return {
                'service': 'Error',
                'version': 'N/A',
                'findings': ['DNS resolution failed (could not resolve hostname)'],
                'recommendation': 'Verify the hostname spelling, DNS settings, or VPN connectivity.',
                'raw_output': output,
                'command': command_str
            }

        # Check if host is down or port is filtered/closed
        if "Host seems down" in output or f"{port}/tcp closed" in output or f"{port}/tcp filtered" in output:
            return {
                'service': 'N/A',
                'version': 'N/A',
                'findings': ['Port closed or host down'],
                'recommendation': 'It is recommended to verify if the service is accessible.',
                'raw_output': output,
                'command': command_str
            }
            
        # Parse NMAP output
        service, version, findings, secure_ciphers = parse_output(output)
        recommendation = generate_recommendations(findings, version, secure_ciphers)
        
        # Format the output dict
        return {
            'service': service or 'Unknown',
            'version': version or 'Unknown',
            'findings': findings,
            'recommendation': recommendation,
            'raw_output': output,
            'command': command_str
        }
            
    except Exception as e:
        return {
            'service': 'Error',
            'version': 'N/A',
            'findings': [f"Execution error: {str(e)}"],
            'recommendation': 'N/A',
            'raw_output': '',
            'command': command_str
        }

def parse_output(output):
    findings = []
    current_date = datetime.now()
    
    # 1. Service and Version disclosure
    # Matches lines like: 443/tcp open  https   nginx 1.18.0
    service_match = re.search(r'^\d+/tcp\s+open\s+([\w\-\/\.]+)\s*(.*)$', output, re.MULTILINE)
    service = ""
    version = ""
    if service_match:
        service = service_match.group(1).strip()
        version_part = service_match.group(2).strip()
        if version_part:
            # We matched something beyond the service name
            if not version_part.startswith('|') and not version_part.startswith('_'):
                version = version_part

    # 2. Extract Certificate Expiry and Issuer
    not_after_match = re.search(r'Not valid after:\s*([0-9T:-]+)', output)
    if not_after_match:
        not_after_str = not_after_match.group(1)
        try:
            # e.g., 2024-01-01T00:00:00
            cert_expiry = datetime.fromisoformat(not_after_str.replace('Z', '+00:00'))
            if cert_expiry.timestamp() < current_date.timestamp():
                findings.append(f"CRITICAL: Certificate Expired on {not_after_str.split('T')[0]}")
        except:
            findings.append("Could not parse certificate expiry limit.")

    issuer_match = re.search(r'Issuer:\s*([^\n]+)', output)
    subject_match = re.search(r'Subject:\s*([^\n]+)', output)
    
    if issuer_match and subject_match:
        issuer = issuer_match.group(1)
        subject = subject_match.group(1)
        
        # Basic check for self-signed
        if issuer == subject:
            findings.append("WARNING: Self-signed certificate detected")
        else:
            trusted_keywords = ['DigiCert', "Let's Encrypt", 'GlobalSign', 'Sectigo', 'GoDaddy', 'Google Trust', 'Amazon', 'Cloudflare', 'IdenTrust', 'Entrust', 'Digi-Cert']
            is_trusted = any(keyword.lower() in issuer.lower() for keyword in trusted_keywords)
            if not is_trusted:
                extracted_issuer = issuer.split('commonName=')[-1].split('/')[0] if 'commonName=' in issuer else issuer[:50]
                findings.append(f"INFO: Certificate issuer may be non-trusted ({extracted_issuer})")

    # 3. Old TLS versions
    if "TLSv1.0:" in output:
        findings.append("CRITICAL: TLSv1.0 is enabled (Outdated/Insecure)")
    if "TLSv1.1:" in output:
        findings.append("CRITICAL: TLSv1.1 is enabled (Outdated/Insecure)")
        
    # 4. Cipher evaluation via Ciphersuite.info API
    weak_ciphers = []
    insecure_ciphers = []
    secure_ciphers = []
    
    # Extract all TLS ciphers
    cipher_matches = re.findall(r'(TLS_[A-Z0-9_]+WITH[A-Z0-9_]+)', output)
    unique_ciphers = list(set(cipher_matches))
    
    for cipher in unique_ciphers:
        security = get_cipher_security(cipher)
        if security == 'insecure':
            insecure_ciphers.append(cipher)
        elif security == 'weak':
            weak_ciphers.append(cipher)
        elif security in ['secure', 'recommended']:
            secure_ciphers.append(cipher)
            
    if weak_ciphers:
        findings.append(f"WARNING: Weak ciphers detected via Ciphersuite.info: {', '.join(weak_ciphers)}")
    if insecure_ciphers:
        findings.append(f"CRITICAL: Insecure/Deprecated ciphers detected via Ciphersuite.info: {', '.join(insecure_ciphers)}")
        
    return service, version, findings, secure_ciphers

def scan_all_ports(ip, job=None, target_ctx=None):
    cmd = ["nmap", "-Pn", "--open", "--stats-every", "3s"]
    
    port_arg = "-p-"
    if job and job.get('ports'):
        sanitized_ports = re.sub(r'[^0-9,\-]', '', job['ports'])
        sanitized_ports = re.sub(r',+', ',', sanitized_ports).strip(',')
        if sanitized_ports:
            port_arg = f"-p{sanitized_ports}"
            
    cmd.append(port_arg)
    
    if job and job.get('timing') and job['timing'] in ['T1', 'T2', 'T3', 'T4', 'T5']:
        cmd.append(f"-{job['timing']}")
        
    cmd.append(ip)
    command_str = " ".join(cmd)
        
    try:
        state, output = _run_nmap_process(cmd, job=job, target_ctx=target_ctx)
        if state == 'aborted':
            return {
                'open_ports': 'Scan aborted by user',
                'raw_output': 'Process deliberately killed mid-scan.',
                'command': command_str
            }
        if state == 'skipped':
            return {
                'open_ports': 'Skipped',
                'raw_output': 'Scan skipped.',
                'command': command_str
            }
        if state == 'restarted':
            return None
        
        if "Failed to resolve" in output:
            return {
                'open_ports': 'Failed to resolve hostname',
                'raw_output': output,
                'command': command_str
            }

        if "Host seems down" in output:
            return {
                'open_ports': 'Host down',
                'raw_output': output,
                'command': command_str
            }
            
        open_ports = []
        lines = output.split('\n')
        for line in lines:
            match = re.match(r'^(\d+)/tcp\s+open\s+', line)
            if match:
                open_ports.append(match.group(1))
                
        open_ports_str = ", ".join(open_ports) if open_ports else "No open ports found"
        
        return {
            'open_ports': open_ports_str,
            'raw_output': output,
            'command': command_str
        }
    except Exception as e:
        return {
            'open_ports': f"Error: {str(e)}",
            'raw_output': '',
            'command': command_str
        }

def scan_ip_accessibility(ip, job=None, target_ctx=None):
    cmd = ["nmap", "-sn", "-n", "--stats-every", "3s", ip]
    command_str = " ".join(cmd)
        
    try:
        state, output = _run_nmap_process(cmd, job=job, target_ctx=target_ctx)
        if state == 'aborted':
            return {
                'accessibility': 'Scan aborted by user',
                'raw_output': 'Process deliberately killed mid-scan.',
                'command': command_str
            }
        if state == 'skipped':
            return {
                'accessibility': 'Skipped',
                'raw_output': 'Scan skipped.',
                'command': command_str
            }
        if state == 'restarted':
            return None
        
        if "Failed to resolve" in output:
            accessibility = "Failed to resolve hostname"
        elif "Host is up" in output:
            accessibility = "Accessible"
        elif "Host seems down" in output:
            accessibility = "Not Accessible"
        else:
            accessibility = "Not Accessible (Blocked)"
            
        return {
            'accessibility': accessibility,
            'raw_output': output,
            'command': command_str
        }
    except Exception as e:
        return {
            'accessibility': f"Error: {str(e)}",
            'raw_output': '',
            'command': command_str
        }

def parse_automator_findings(output):
    findings = []
    open_ports = []
    
    # Extract open ports
    # e.g., 80/tcp open http nginx 1.18.0
    for line in output.split('\n'):
        line_stripped = line.strip()
        port_match = re.match(r'^(\d+/(tcp|udp))\s+open\s+', line_stripped)
        if port_match:
            open_ports.append(port_match.group(1))
            
    # Extract vulnerabilities and issues
    # Matches CVEs (e.g. CVE-2021-34473)
    cves = re.findall(r'(CVE-\d{4}-\d+)', output, re.IGNORECASE)
    if cves:
        unique_cves = sorted(list(set(cves)))
        findings.append(f"CRITICAL: Identified CVEs: {', '.join(unique_cves)}")
        
    # Matches VULNERABLE indicators
    vulnerable_lines = []
    for line in output.split('\n'):
        if 'VULNERABLE' in line.upper() and not 'NOT VULNERABLE' in line.upper():
            vulnerable_lines.append(line.strip())
    if vulnerable_lines:
        findings.append("CRITICAL: Vulnerability script matched active VULNERABLE flags")
        
    # Check for expired/weak TLS issues in the output if ssl scripts were run
    if "TLSv1.0:" in output:
        findings.append("CRITICAL: TLSv1.0 is enabled (Outdated/Insecure)")
    if "TLSv1.1:" in output:
        findings.append("CRITICAL: TLSv1.1 is enabled (Outdated/Insecure)")
        
    # Check expired certificates
    if "expired" in output.lower():
        findings.append("CRITICAL: Expired certificate detected")
        
    # Check self-signed
    if "self-signed" in output.lower():
        findings.append("WARNING: Self-signed certificate detected")
        
    # Weak ciphers
    weak_ciphers = []
    insecure_ciphers = []
    cipher_matches = re.findall(r'(TLS_[A-Z0-9_]+WITH[A-Z0-9_]+)', output)
    unique_ciphers = list(set(cipher_matches))
    for cipher in unique_ciphers:
        security = get_cipher_security(cipher)
        if security == 'insecure':
            insecure_ciphers.append(cipher)
        elif security == 'weak':
            weak_ciphers.append(cipher)
    if weak_ciphers:
        findings.append(f"WARNING: Weak ciphers detected: {', '.join(weak_ciphers)}")
    if insecure_ciphers:
        findings.append(f"CRITICAL: Insecure/Deprecated ciphers detected: {', '.join(insecure_ciphers)}")
        
    if not findings:
        if open_ports:
            findings.append("INFO: Ports open, no critical vulnerabilities identified in scan")
        else:
            findings.append("Clean")
            
    return ", ".join(open_ports) if open_ports else "No open ports found", findings

def scan_nmap_automator(ip, scan_type, job_id=None, job=None, target_ctx=None):
    # Ensure scan_type is valid
    valid_types = ['network', 'port', 'script', 'full', 'udp', 'vulns', 'recon', 'all']
    s_type = scan_type.lower()
    if s_type not in valid_types:
        s_type = 'port'
        
    # Configure output directory under uploads/automator/<job_id>/<ip>
    output_dir = f"uploads/automator/{job_id}/{ip}" if job_id else f"uploads/automator/temp/{ip}"
    os.makedirs(output_dir, exist_ok=True)
    
    cmd = ["bash", "nmapAutomator.sh", "-H", ip, "-t", s_type, "-o", output_dir]
    command_str = " ".join(cmd)
    
    try:
        # Run subprocess with DEVNULL stdin to make head -n 1 non-blocking
        state, output = _run_nmap_process(cmd, job=job, target_ctx=target_ctx, stdin_devnull=True)
        if state == 'aborted':
            return {
                'open_ports': 'Scan aborted by user',
                'findings': ['Scan aborted by user'],
                'raw_output': 'Process deliberately killed mid-scan.',
                'command': command_str
            }
        if state == 'skipped':
            return {
                'open_ports': 'Skipped',
                'findings': ['Manually skipped by user'],
                'raw_output': 'Scan skipped per user request.',
                'command': command_str
            }
        if state == 'restarted':
            return None
        
        # Check if host is down or unresolvable
        if "Host seems down" in output or "Could not resolve IP" in output or "Failed to resolve" in output:
            return {
                'open_ports': 'Host down/unresolvable',
                'findings': ['Host is unreachable or IP could not be resolved'],
                'raw_output': output,
                'command': command_str
            }
            
        open_ports, findings = parse_automator_findings(output)
        
        return {
            'open_ports': open_ports,
            'findings': findings,
            'raw_output': output,
            'command': command_str
        }
        
    except Exception as e:
        return {
            'open_ports': 'Error',
            'findings': [f"Execution error: {str(e)}"],
            'raw_output': '',
            'command': command_str
        }


DEFAULT_WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wordlists', 'common_dirs.txt')
SENSITIVE_PATHS = ('.env', '.git', 'backup', 'db.sql', 'dump.sql', 'phpmyadmin', 'adminer', 'actuator', 'swagger', 'phpinfo', 'config', 'server-status')


def _normalize_web_url(raw_target):
    target = str(raw_target).strip()
    if not target:
        return ''
    if target.startswith(('http://', 'https://')):
        return target.rstrip('/')
    return f"https://{target.rstrip('/')}"


def _analyze_gobuster_hits(hits):
    """Build accessible directory summary and security findings from discovered hits."""
    if not hits:
        return 'No accessible directories found', ['No accessible directories discovered']

    accessible_parts = []
    findings = []
    for path, status, size in hits:
        label = f"{path} ({status})"
        accessible_parts.append(label)
        lower_path = path.lower()
        if status in (200, 204) and any(s in lower_path for s in SENSITIVE_PATHS):
            findings.append(f"CRITICAL: Sensitive path accessible: {path} (HTTP {status}, {size}B)")
        elif status in (200, 204) and any(a in lower_path for a in ('admin', 'login', 'console', 'dashboard', 'portal', 'metrics')):
            findings.append(f"WARNING: Privileged/Admin endpoint exposed: {path} (HTTP {status})")
        elif status in (301, 302, 307):
            findings.append(f"INFO: Redirect detected at {path} (HTTP {status})")
        elif status == 401:
            findings.append(f"INFO: Protected endpoint (Auth required) at {path} (HTTP 401)")
        elif status == 403:
            findings.append(f"INFO: Forbidden/Restricted path exists at {path} (HTTP 403)")
        else:
            findings.append(f"INFO: Accessible path {path} (HTTP {status}, {size}B)")

    return ", ".join(accessible_parts[:15]) + (f" (+{len(accessible_parts) - 15} more)" if len(accessible_parts) > 15 else ""), findings


def scan_gobuster_dirs(target, wordlist_path=None, extensions='', threads=10, status_codes='200,204,301,302,307,401,403', recursive=False, max_depth=2, job=None, target_ctx=None):
    """Run directory busting via gobuster CLI if installed, or built-in concurrent HTTP prober (with optional recursion and multi-wordlist deduplication)."""
    import shutil
    import tempfile
    from concurrent.futures import ThreadPoolExecutor, as_completed

    url = _normalize_web_url(target)
    if isinstance(wordlist_path, (list, tuple)):
        w_paths = [p for p in wordlist_path if p and os.path.exists(p)]
    elif wordlist_path and os.path.exists(wordlist_path):
        w_paths = [wordlist_path]
    else:
        w_paths = []
    if not w_paths:
        w_paths = [DEFAULT_WORDLIST_PATH]

    words = []
    seen_words = set()
    raw_word_count = 0
    for wp in w_paths:
        try:
            with open(wp, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    w = line.strip().lstrip('/')
                    if not w or w.startswith('#'):
                        continue
                    raw_word_count += 1
                    if w not in seen_words:
                        seen_words.add(w)
                        words.append(w)
        except Exception:
            pass

    w_label = ", ".join(os.path.basename(p) for p in w_paths)
    threads = max(1, min(int(threads or 10), 40))
    ext_list = [e.strip().lstrip('.') for e in str(extensions or '').split(',') if e.strip()]
    allowed_codes = set()
    for c in str(status_codes or '200,204,301,302,307,401,403').split(','):
        c = c.strip()
        if c.isdigit():
            allowed_codes.add(int(c))
    if not allowed_codes:
        allowed_codes = {200, 204, 301, 302, 307, 401, 403}

    gobuster_bin = shutil.which('gobuster')
    cmd_parts = ['gobuster', 'dir', '-u', url, '-w', w_paths[0], '-t', str(threads), '-s', ','.join(str(x) for x in sorted(allowed_codes)), '-k', '--no-error']
    if ext_list:
        cmd_parts.extend(['-x', ','.join(ext_list)])
    if recursive:
        cmd_parts.extend(['--recursive', f'--max-depth={max_depth}'])
    command_str = " ".join(cmd_parts)

    if gobuster_bin and not recursive:
        temp_wl = None
        try:
            if len(w_paths) > 1:
                temp_wl = tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False, encoding='utf-8')
                temp_wl.write('\n'.join(words))
                temp_wl.close()
                cmd_parts[5] = temp_wl.name
                command_str = " ".join(cmd_parts)
            state, output = _run_nmap_process(cmd_parts, job=job, target_ctx=target_ctx)
            if state == 'aborted':
                return {'accessible_dirs': 'Scan aborted by user', 'total_found': 0, 'findings': ['Scan aborted by user'], 'raw_output': 'Process deliberately killed mid-scan.', 'command': command_str}
            if state == 'skipped':
                return {'accessible_dirs': 'Skipped', 'total_found': 0, 'findings': ['Manually skipped by user'], 'raw_output': 'Scan skipped per user request.', 'command': command_str}
            if state == 'restarted':
                return None

            hits = []
            for line in output.splitlines():
                m = re.match(r'^(/[^\s]*)\s+\(Status:\s*(\d+)\)\s*\[Size:\s*(\d+)\]', line.strip())
                if m:
                    hits.append((m.group(1), int(m.group(2)), int(m.group(3))))
            acc_str, findings = _analyze_gobuster_hits(hits)
            return {
                'accessible_dirs': acc_str,
                'total_found': len(hits),
                'base_url': url,
                'findings': findings,
                'raw_output': output,
                'command': command_str,
            }
        except Exception as e:
            return {'accessible_dirs': 'Error', 'total_found': 0, 'findings': [f"Execution error: {str(e)}"], 'raw_output': '', 'command': command_str}
        finally:
            if temp_wl and os.path.exists(temp_wl.name):
                try:
                    os.remove(temp_wl.name)
                except Exception:
                    pass

    # Built-in Python concurrent directory scanner fallback when gobuster binary is absent
    ctx = target_ctx if target_ctx is not None else job
    if ctx is not None:
        ctx['live_output'] = ''

    def log_line(msg):
        if ctx is not None:
            ctx['live_output'] += msg + '\n'
        return msg + '\n'

    if not words:
        return {'accessible_dirs': 'Error', 'total_found': 0, 'findings': ['Wordlist error: no valid words loaded'], 'raw_output': '', 'command': command_str}

    probe_paths = []
    for w in words:
        probe_paths.append(f"/{w}")
        for ext in ext_list:
            probe_paths.append(f"/{w}.{ext}")

    dedup_removed = max(0, raw_word_count - len(words))
    raw_lines = []
    raw_lines.append(log_line(f"==============================================================="))
    raw_lines.append(log_line(f"Gobuster Directory Scan (Python Engine)"))
    raw_lines.append(log_line(f"Target: {url} | Wordlist(s): {w_label} ({len(probe_paths)} unique paths, {dedup_removed} duplicates removed) | Threads: {threads}"))
    raw_lines.append(log_line(f"==============================================================="))

    # Verify base connectivity (fallback from https to http if needed)
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (NMAP-Security-Suite-Gobuster)'})

    active_base = url
    try:
        session.get(active_base, timeout=5, verify=False, allow_redirects=False)
    except Exception:
        if active_base.startswith('https://') and not str(target).strip().startswith('https://'):
            alt_base = 'http://' + active_base[len('https://'):]
            try:
                session.get(alt_base, timeout=5, verify=False, allow_redirects=False)
                active_base = alt_base
                raw_lines.append(log_line(f"INFO: HTTPS unreachable, falling back to {active_base}"))
            except Exception as conn_err:
                err_msg = f"Target unreachable: {str(conn_err)}"
                raw_lines.append(log_line(f"ERROR: {err_msg}"))
                return {
                    'accessible_dirs': 'Target unreachable',
                    'total_found': 0,
                    'findings': [err_msg],
                    'raw_output': "".join(raw_lines),
                    'command': command_str,
                }
        else:
            err_msg = f"Target unreachable at {active_base}"
            raw_lines.append(log_line(f"ERROR: {err_msg}"))
            return {
                'accessible_dirs': 'Target unreachable',
                'total_found': 0,
                'findings': [err_msg],
                'raw_output': "".join(raw_lines),
                'command': command_str,
            }

    hits = []
    hits_lock = threading.Lock()
    stop_flag = {'value': None}
    max_depth = max(1, min(int(max_depth or 2), 4)) if recursive else 0
    seen_hits = set()
    visited_prefixes = {''}
    bfs_queue = [('', 0)]
    static_file_exts = ('.txt', '.json', '.xml', '.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.zip', '.sql', '.bak', '.log', '.md', '.php', '.html')

    def check_controls():
        while ctx is not None and (ctx.get('paused') or (job is not None and job.get('status') == 'paused')):
            if (job is not None and job.get('status') == 'aborted') or ctx.get('abort_current') or ctx.get('skip_current') or ctx.get('restart_current'):
                break
            time.sleep(0.3)
        if job is not None and job.get('status') == 'aborted':
            return 'aborted'
        if ctx is not None:
            if ctx.get('abort_current'):
                ctx['abort_current'] = False
                return 'aborted'
            if ctx.get('skip_current'):
                ctx['skip_current'] = False
                return 'skipped'
            if ctx.get('restart_current'):
                ctx['restart_current'] = False
                ctx['restarted'] = True
                return 'restarted'
        return None

    while bfs_queue and not stop_flag['value']:
        prefix, depth = bfs_queue.pop(0)
        if depth > 0:
            raw_lines.append(log_line(f"--- [Depth {depth}] Recursing into {prefix}/ ---"))

        level_dirs = []
        level_lock = threading.Lock()
        current_paths = [f"{prefix}{p}" for p in probe_paths]

        def probe(path):
            ctrl = check_controls()
            if ctrl:
                stop_flag['value'] = ctrl
                return
            if stop_flag['value']:
                return
            try:
                resp = session.get(f"{active_base}{path}", timeout=4, verify=False, allow_redirects=False)
                if resp.status_code in allowed_codes:
                    size = len(resp.content or b'')
                    line = f"{path:<36} (Status: {resp.status_code}) [Size: {size}]"
                    with hits_lock:
                        if path not in seen_hits:
                            seen_hits.add(path)
                            hits.append((path, resp.status_code, size))
                            raw_lines.append(log_line(line))
                    clean_p = path.rstrip('/')
                    if recursive and depth < max_depth and clean_p and not clean_p.lower().endswith(static_file_exts):
                        with level_lock:
                            if clean_p not in visited_prefixes:
                                visited_prefixes.add(clean_p)
                                level_dirs.append(clean_p)
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = [pool.submit(probe, p) for p in current_paths]
            for fut in as_completed(futures):
                if stop_flag['value']:
                    break
                try:
                    fut.result()
                except Exception:
                    pass

        for d in level_dirs:
            bfs_queue.append((d, depth + 1))

    if stop_flag['value'] == 'aborted':
        return {'accessible_dirs': 'Scan aborted by user', 'total_found': len(hits), 'findings': ['Scan aborted by user'], 'raw_output': "".join(raw_lines), 'command': command_str}
    if stop_flag['value'] == 'skipped':
        return {'accessible_dirs': 'Skipped', 'total_found': len(hits), 'findings': ['Manually skipped by user'], 'raw_output': "".join(raw_lines), 'command': command_str}
    if stop_flag['value'] == 'restarted':
        return None

    raw_lines.append(log_line(f"==============================================================="))
    raw_lines.append(log_line(f"Finished: {len(hits)} accessible paths discovered"))
    acc_str, findings = _analyze_gobuster_hits(hits)
    return {
        'accessible_dirs': acc_str,
        'total_found': len(hits),
        'base_url': active_base,
        'findings': findings,
        'raw_output': "".join(raw_lines),
        'command': command_str,
    }


