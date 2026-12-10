(function (global) {
    'use strict';

    // --- 1. Ongoing & Upcoming Target Queue UI ---
    function renderTargetQueue(jobId, data, onRefresh) {
        const panel = document.getElementById('target-queue-panel');
        const activeList = document.getElementById('active-targets-list');
        const upcomingList = document.getElementById('upcoming-targets-list');

        const liveConcInput = document.getElementById('live-concurrency-input');
        const updateConcBtn = document.getElementById('update-concurrency-btn');
        if (liveConcInput && data.concurrency && document.activeElement !== liveConcInput) {
            liveConcInput.value = data.concurrency;
        }
        if (updateConcBtn && liveConcInput) {
            updateConcBtn.onclick = () => {
                const val = Math.max(1, Math.min(50, parseInt(liveConcInput.value || '1', 10) || 1));
                liveConcInput.value = val;
                fetch(`/api/set_concurrency/${jobId}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ concurrency: val })
                })
                .then(res => res.json())
                .then(() => {
                    if (typeof onRefresh === 'function') onRefresh();
                })
                .catch(err => console.error(err));
            };
        }

        if (!panel || !activeList || !upcomingList) return;

        const active = data.active_targets || [];
        const upcoming = data.upcoming_targets || [];

        if (data.status === 'completed' || data.status === 'aborted') {
            panel.classList.add('hidden');
            return;
        }
        panel.classList.remove('hidden');

        // Render Ongoing (Active) Targets
        activeList.innerHTML = '';
        if (active.length === 0) {
            activeList.innerHTML = '<div class="queue-empty">No active targets right now.</div>';
        } else {
            active.forEach(item => {
                const row = document.createElement('div');
                row.className = 'queue-item';

                const info = document.createElement('div');
                info.className = 'queue-item-info';
                const badgeClass = item.paused ? 'badge-warning' : 'badge-info';
                const stateText = item.paused ? 'Paused' : `${item.elapsed || 0}s`;
                info.innerHTML = `<span class="queue-target-name">${escapeHtml(item.target)}</span> <span class="badge ${badgeClass}">${stateText}</span>`;

                const actions = document.createElement('div');
                actions.className = 'queue-item-actions';

                const pauseBtn = document.createElement('button');
                pauseBtn.className = 'btn-sm';
                pauseBtn.type = 'button';
                pauseBtn.textContent = item.paused ? 'Resume' : 'Pause';
                pauseBtn.style.background = item.paused ? 'rgba(46, 160, 67, 0.2)' : 'rgba(210, 153, 34, 0.2)';
                pauseBtn.style.borderColor = item.paused ? 'rgba(46, 160, 67, 0.5)' : 'rgba(210, 153, 34, 0.5)';
                pauseBtn.onclick = () => sendTargetAction(jobId, item.id, item.paused ? 'resume' : 'pause', onRefresh);

                const abortBtn = document.createElement('button');
                abortBtn.className = 'btn-sm';
                abortBtn.type = 'button';
                abortBtn.textContent = 'Abort';
                abortBtn.style.background = 'rgba(248, 81, 73, 0.2)';
                abortBtn.style.borderColor = 'rgba(248, 81, 73, 0.5)';
                abortBtn.onclick = () => sendTargetAction(jobId, item.id, 'abort', onRefresh);

                actions.appendChild(pauseBtn);
                actions.appendChild(abortBtn);
                row.appendChild(info);
                row.appendChild(actions);
                activeList.appendChild(row);
            });
        }

        // Render Upcoming Targets
        upcomingList.innerHTML = '';
        if (upcoming.length === 0) {
            upcomingList.innerHTML = '<div class="queue-empty">No upcoming targets in queue.</div>';
        } else {
            upcoming.forEach(item => {
                const row = document.createElement('div');
                row.className = 'queue-item';

                const info = document.createElement('div');
                info.className = 'queue-item-info';
                info.innerHTML = `<span class="queue-target-name">${escapeHtml(item.target)}</span> <span class="badge" style="background: rgba(139,148,158,0.15); border-color: rgba(139,148,158,0.3);">Queued</span>`;

                const actions = document.createElement('div');
                actions.className = 'queue-item-actions';

                const delBtn = document.createElement('button');
                delBtn.className = 'btn-sm';
                delBtn.type = 'button';
                delBtn.textContent = 'Delete';
                delBtn.style.background = 'rgba(248, 81, 73, 0.15)';
                delBtn.style.borderColor = 'rgba(248, 81, 73, 0.45)';
                delBtn.onclick = () => sendTargetAction(jobId, item.id, 'delete', onRefresh);

                actions.appendChild(delBtn);
                row.appendChild(info);
                row.appendChild(actions);
                upcomingList.appendChild(row);
            });
        }
    }

    function sendTargetAction(jobId, targetId, action, onRefresh) {
        fetch(`/api/target_action/${jobId}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target_id: targetId, action: action })
        })
        .then(res => res.json())
        .then(() => {
            if (typeof onRefresh === 'function') onRefresh();
        })
        .catch(err => console.error(err));
    }

    // --- 2. Tabbed Live CLI View ---
    let selectedLiveTabId = null;

    function updateLiveCliTabs(data, tabsContainer, outputEl) {
        if (!outputEl) return;
        const targets = data.targets || [];

        if (!tabsContainer || targets.length === 0) {
            if (tabsContainer) tabsContainer.innerHTML = '';
            outputEl.textContent = data.output || 'Waiting for output...';
            outputEl.scrollTop = outputEl.scrollHeight;
            return;
        }

        if (!selectedLiveTabId || !targets.some(t => t.id === selectedLiveTabId)) {
            selectedLiveTabId = targets[0].id;
        }

        tabsContainer.innerHTML = '';
        targets.forEach(t => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'live-tab-btn' + (t.id === selectedLiveTabId ? ' active' : '');
            const statusMark = t.paused ? ' (Paused)' : ` (${t.elapsed || 0}s)`;
            btn.textContent = `${t.target}${statusMark}`;
            btn.onclick = () => {
                selectedLiveTabId = t.id;
                updateLiveCliTabs(data, tabsContainer, outputEl);
            };
            tabsContainer.appendChild(btn);
        });

        const activeTarget = targets.find(t => t.id === selectedLiveTabId) || targets[0];
        outputEl.textContent = activeTarget.output || 'Waiting for NMAP to initialize...';
        outputEl.scrollTop = outputEl.scrollHeight;
    }

    // --- 3. HTML-Style Report -> PNG Rendering & Bulk ZIP ---
    function filterRawLines(rawOutput) {
        const unwanted = ['Stats:', 'Starting Nmap', 'Nmap done:', 'Nmap scan report for', 'Host is up'];
        return (rawOutput || '').split('\n').filter(line => {
            const s = line.trim();
            if (unwanted.some(p => s.startsWith(p))) return false;
            if (s.includes('Timing: About') || s.includes('elapsed -')) return false;
            return true;
        });
    }

    function getStyledLines(scanType, res) {
        const lines = filterRawLines(res.raw_output);
        if (scanType === 'port') {
            return lines.map(line => ({
                text: line,
                color: /^\d+\/tcp\s+open/.test(line) ? '#58a6ff' : '#c9d1d9',
                bold: /^\d+\/tcp\s+open/.test(line)
            }));
        }
        if (scanType === 'ip') {
            return lines.map(line => ({
                text: line,
                color: line.includes('Host is up') ? '#3fb950' : '#c9d1d9',
                bold: line.includes('Host is up')
            }));
        }
        const badKeywords = scanType === 'automator'
            ? ['CRITICAL', 'WARNING', 'VULNERABLE', 'CVE-', 'Weak', 'Insecure', 'Expired', 'Self-signed', 'non-trusted', 'untrusted', 'TLSv1.0', 'TLSv1.1']
            : ['TLSv1.0', 'TLSv1.1'];
        if (scanType === 'service') {
            const findings = res.findings || '';
            if (findings.includes('Expired')) badKeywords.push('Not valid after:');
            if (findings.includes('Self-signed') || findings.includes('non-trusted')) badKeywords.push('Issuer:', 'Subject:');
            const ciphers = findings.match(/TLS_[A-Z0-9_]+WITH[A-Z0-9_]+/g) || [];
            badKeywords.push(...ciphers);
        }
        return lines.map(line => {
            const upper = line.toUpperCase();
            let isBad = badKeywords.some(kw => upper.includes(kw.toUpperCase()));
            if (!isBad && /^\d+\/(tcp|udp)\s+open/.test(line.trim())) {
                const m = line.trim().match(/^\d+\/(tcp|udp)\s+open\s+[\w\-\/\.]+\s+(.*)$/);
                if (m) {
                    const vp = m[2].trim();
                    if (vp && !vp.startsWith('|') && !vp.startsWith('_') && /\d/.test(vp)) {
                        isBad = true;
                    }
                }
            }
            return { text: line, color: isBad ? '#ff5555' : '#c9d1d9', bold: isBad };
        });
    }

    function getPngFilename(scanType, res) {
        const safeIp = (res.ip || 'target').replace(/[^A-Za-z0-9_\-]/g, '_');
        let base;
        if (scanType === 'port') base = `open_ports_${safeIp}`;
        else if (scanType === 'ip') base = `ip_accessibility_${safeIp}`;
        else if (scanType === 'automator') base = `nmap_automator_${safeIp}`;
        else {
            const safePort = String(res.port || '').replace(/[^A-Za-z0-9_\-]/g, '_');
            base = `nmap_raw_${safeIp}_${safePort}`;
        }
        return `${base.replace(/\./g, '_')}.png`;
    }

    function renderResultToPngBlob(scanType, res) {
        return new Promise((resolve) => {
            const heading = scanType === 'port'
                ? `Open Ports Scan Result for ${res.ip}`
                : scanType === 'ip'
                    ? `IP Accessibility Scan Result for ${res.ip}`
                    : scanType === 'automator'
                        ? `NMAP Automator Scan Result for ${res.ip}`
                        : `NMAP Scan Result for ${res.ip} (Port ${res.port || ''})`;

            const styledLines = getStyledLines(scanType, res);
            const width = 1100;
            const padding = 28;
            const lineHeight = 20;
            const maxChars = 115;

            const wrapped = [];
            styledLines.forEach(item => {
                const txt = item.text || '';
                if (txt.length <= maxChars) {
                    wrapped.push(item);
                } else {
                    for (let i = 0; i < txt.length; i += maxChars) {
                        wrapped.push({ text: txt.slice(i, i + maxChars), color: item.color, bold: item.bold });
                    }
                }
            });
            if (wrapped.length === 0) {
                wrapped.push({ text: '(No output lines)', color: '#8b949e', bold: false });
            }

            const headerHeight = 90;
            const height = Math.max(240, headerHeight + wrapped.length * lineHeight + padding * 2);

            const canvas = document.createElement('canvas');
            canvas.width = width;
            canvas.height = height;
            const ctx = canvas.getContext('2d');

            ctx.fillStyle = '#0d1117';
            ctx.fillRect(0, 0, width, height);

            ctx.fillStyle = '#e6edf3';
            ctx.font = 'bold 20px monospace';
            ctx.fillText(heading, padding, padding + 20);

            ctx.fillStyle = '#8b949e';
            ctx.font = '13px monospace';
            const cmdText = `Command: ${(res.command || '').slice(0, 120)}`;
            ctx.fillText(cmdText, padding, padding + 46);

            ctx.strokeStyle = '#30363d';
            ctx.beginPath();
            ctx.moveTo(padding, padding + 64);
            ctx.lineTo(width - padding, padding + 64);
            ctx.stroke();

            let y = padding + 92;
            wrapped.forEach(item => {
                ctx.fillStyle = item.color;
                ctx.font = `${item.bold ? 'bold ' : ''}14px monospace`;
                ctx.fillText(item.text, padding, y);
                y += lineHeight;
            });

            canvas.toBlob(blob => resolve(blob), 'image/png');
        });
    }

    function downloadSinglePng(scanType, res) {
        renderResultToPngBlob(scanType, res).then(blob => {
            if (!blob) return;
            triggerBlobDownload(blob, getPngFilename(scanType, res));
        });
    }

    const MAX_ZIP_BYTES = 5 * 1024 * 1024; // 5 MB max per split zip

    async function downloadEntriesAsZips(entries, baseFilename, splitEnabled) {
        if (!entries.length) return;
        if (!splitEnabled) {
            const zipBlob = createZipBlob(entries);
            triggerBlobDownload(zipBlob, `${baseFilename}.zip`);
            return;
        }

        const encoder = new TextEncoder();
        const chunks = [];
        let currentChunk = [];
        let currentBytes = 22; // EOCD size

        for (const entry of entries) {
            const nameLen = encoder.encode(entry.name).length;
            const entryOverhead = 30 + nameLen + 46 + nameLen;
            const entryTotal = entryOverhead + entry.data.length;

            if (currentChunk.length > 0 && (currentBytes + entryTotal) > MAX_ZIP_BYTES) {
                chunks.push(currentChunk);
                currentChunk = [];
                currentBytes = 22;
            }
            currentChunk.push(entry);
            currentBytes += entryTotal;
        }
        if (currentChunk.length > 0) {
            chunks.push(currentChunk);
        }

        for (let i = 0; i < chunks.length; i++) {
            const zipBlob = createZipBlob(chunks[i]);
            const suffix = chunks.length > 1 ? `_part${i + 1}` : '';
            triggerBlobDownload(zipBlob, `${baseFilename}${suffix}.zip`);
            if (i + 1 < chunks.length) {
                await new Promise(r => setTimeout(r, 350));
            }
        }
    }

    function downloadBulkHtmlZip(jobId, selectedIds, splitEnabled) {
        if (splitEnabled) {
            fetch(`/api/download_bulk_html/${jobId}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_ids: selectedIds, as_json: true })
            })
            .then(res => {
                if (!res.ok) throw new Error('Bulk HTML export failed');
                return res.json();
            })
            .then(async data => {
                const encoder = new TextEncoder();
                const entries = (data.files || []).map(f => ({
                    name: f.name,
                    data: encoder.encode(f.content || '')
                }));
                await downloadEntriesAsZips(entries, `nmap_html_pocs_${jobId.slice(0, 8)}`, true);
            })
            .catch(err => alert(err.message));
            return;
        }

        fetch(`/api/download_bulk_html/${jobId}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target_ids: selectedIds })
        })
        .then(res => {
            if (!res.ok) throw new Error('Bulk HTML export failed');
            return res.blob();
        })
        .then(blob => triggerBlobDownload(blob, `nmap_html_pocs_${jobId.slice(0, 8)}.zip`))
        .catch(err => alert(err.message));
    }

    async function buildPngEntries(scanType, results, selectedIds) {
        const subset = selectedIds && selectedIds.length > 0
            ? results.filter(r => selectedIds.includes(r.id))
            : results;
        if (!subset.length) {
            alert('No scan results available for PNG export.');
            return [];
        }
        const entries = [];
        const used = {};
        for (const res of subset) {
            const blob = await renderResultToPngBlob(scanType, res);
            if (!blob) continue;
            let name = getPngFilename(scanType, res);
            if (used[name]) {
                used[name] += 1;
                name = name.replace(/\.png$/, `_${used[name]}.png`);
            } else {
                used[name] = 1;
            }
            const buf = new Uint8Array(await blob.arrayBuffer());
            entries.push({ name, data: buf, blob });
        }
        return entries;
    }

    async function downloadBulkPngZip(scanType, results, selectedIds, jobId, splitEnabled) {
        const entries = await buildPngEntries(scanType, results, selectedIds);
        if (!entries.length) return;
        await downloadEntriesAsZips(entries, `nmap_png_pocs_${(jobId || 'scan').slice(0, 8)}`, Boolean(splitEnabled));
    }

    async function downloadBulkPngSeparate(scanType, results, selectedIds) {
        const entries = await buildPngEntries(scanType, results, selectedIds);
        if (!entries.length) return;
        for (let i = 0; i < entries.length; i++) {
            triggerBlobDownload(entries[i].blob, entries[i].name);
            if (i + 1 < entries.length) {
                await new Promise(r => setTimeout(r, 220));
            }
        }
    }

    function triggerBlobDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    // Minimal Store-mode ZIP builder (no external dependencies)
    function crc32(bytes) {
        let c = 0xFFFFFFFF;
        for (let i = 0; i < bytes.length; i++) {
            c ^= bytes[i];
            for (let k = 0; k < 8; k++) {
                c = (c >>> 1) ^ (c & 1 ? 0xEDB88320 : 0);
            }
        }
        return (c ^ 0xFFFFFFFF) >>> 0;
    }

    function createZipBlob(entries) {
        const encoder = new TextEncoder();
        const localParts = [];
        const centralParts = [];
        let offset = 0;

        entries.forEach(entry => {
            const nameBytes = encoder.encode(entry.name);
            const data = entry.data;
            const crc = crc32(data);

            const local = new Uint8Array(30 + nameBytes.length);
            const lv = new DataView(local.buffer);
            lv.setUint32(0, 0x04034b50, true);
            lv.setUint16(4, 20, true);
            lv.setUint16(6, 0, true);
            lv.setUint16(8, 0, true);
            lv.setUint16(10, 0, true);
            lv.setUint16(12, 0, true);
            lv.setUint32(14, crc, true);
            lv.setUint32(18, data.length, true);
            lv.setUint32(22, data.length, true);
            lv.setUint16(26, nameBytes.length, true);
            lv.setUint16(28, 0, true);
            local.set(nameBytes, 30);

            const central = new Uint8Array(46 + nameBytes.length);
            const cv = new DataView(central.buffer);
            cv.setUint32(0, 0x02014b50, true);
            cv.setUint16(4, 20, true);
            cv.setUint16(6, 20, true);
            cv.setUint16(8, 0, true);
            cv.setUint16(10, 0, true);
            cv.setUint16(12, 0, true);
            cv.setUint16(14, 0, true);
            cv.setUint32(16, crc, true);
            cv.setUint32(20, data.length, true);
            cv.setUint32(24, data.length, true);
            cv.setUint16(28, nameBytes.length, true);
            cv.setUint16(30, 0, true);
            cv.setUint16(32, 0, true);
            cv.setUint16(34, 0, true);
            cv.setUint16(36, 0, true);
            cv.setUint32(38, 0, true);
            cv.setUint32(42, offset, true);
            central.set(nameBytes, 46);

            localParts.push(local, data);
            centralParts.push(central);
            offset += local.length + data.length;
        });

        const centralSize = centralParts.reduce((s, p) => s + p.length, 0);
        const eocd = new Uint8Array(22);
        const ev = new DataView(eocd.buffer);
        ev.setUint32(0, 0x06054b50, true);
        ev.setUint16(4, 0, true);
        ev.setUint16(6, 0, true);
        ev.setUint16(8, entries.length, true);
        ev.setUint16(10, entries.length, true);
        ev.setUint32(12, centralSize, true);
        ev.setUint32(16, offset, true);
        ev.setUint16(20, 0, true);

        return new Blob([...localParts, ...centralParts, eocd], { type: 'application/zip' });
    }

    // --- 4. Power-Cut / Saved Jobs Recovery & Auto-Reconnect ---
    function loadRecoverableJobs(scanType, onAttachJob) {
        const container = document.getElementById('saved-jobs-panel');
        const listEl = document.getElementById('saved-jobs-list');

        fetch(`/api/jobs?type=${encodeURIComponent(scanType)}`)
            .then(res => res.json())
            .then(data => {
                const jobs = (data.jobs || []).filter(j => j.total > 0);
                const openJobId = sessionStorage.getItem(`nmap_open_job_${scanType}`);
                if (openJobId) {
                    sessionStorage.removeItem(`nmap_open_job_${scanType}`);
                    if (jobs.some(j => j.job_id === openJobId) && typeof onAttachJob === 'function') {
                        onAttachJob(openJobId);
                        return;
                    }
                }
                const savedJobId = localStorage.getItem(`nmap_active_job_${scanType}`);

                // Automatically restore any ongoing (running or paused) session on page refresh
                const ongoingJob =
                    (savedJobId && jobs.find(j => j.job_id === savedJobId && (j.status === 'running' || j.status === 'paused'))) ||
                    jobs.find(j => j.status === 'running' || j.status === 'paused');

                if (ongoingJob && typeof onAttachJob === 'function') {
                    onAttachJob(ongoingJob.job_id);
                    return;
                }

                if (!container || !listEl) return;
                if (jobs.length === 0) {
                    container.classList.add('hidden');
                    return;
                }
                container.classList.remove('hidden');
                listEl.innerHTML = '';

                jobs.slice(0, 5).forEach(job => {
                    const row = document.createElement('div');
                    row.className = 'queue-item';
                    const when = job.updated_at ? new Date(job.updated_at * 1000).toLocaleString() : '';
                    const isResumable = (job.status === 'interrupted' || job.status === 'paused' || job.status === 'aborted') && job.remaining > 0;
                    const badgeClass = job.status === 'completed'
                        ? 'badge-info'
                        : job.status === 'interrupted'
                            ? 'badge-warning'
                            : 'badge-critical';

                    const info = document.createElement('div');
                    info.className = 'queue-item-info';
                    info.innerHTML = `
                        <span class="queue-target-name">Job ${escapeHtml(job.job_id.slice(0, 8))}</span>
                        <span class="badge ${badgeClass}">${escapeHtml(job.status)}</span>
                        <span class="text-sm" style="color: var(--text-secondary);">${job.completed}/${job.total} done${when ? ' • ' + escapeHtml(when) : ''}</span>
                    `;

                    const actions = document.createElement('div');
                    actions.className = 'queue-item-actions';

                    if (isResumable) {
                        const resumeBtn = document.createElement('button');
                        resumeBtn.type = 'button';
                        resumeBtn.className = 'btn-sm';
                        resumeBtn.textContent = `Resume (${job.remaining} left)`;
                        resumeBtn.style.background = 'rgba(46, 160, 67, 0.2)';
                        resumeBtn.style.borderColor = 'rgba(46, 160, 67, 0.5)';
                        resumeBtn.onclick = () => {
                            fetch(`/api/resume_job/${job.job_id}`, {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({})
                            })
                            .then(r => r.json())
                            .then(() => onAttachJob(job.job_id));
                        };
                        actions.appendChild(resumeBtn);
                    }

                    const viewBtn = document.createElement('button');
                    viewBtn.type = 'button';
                    viewBtn.className = 'btn-sm';
                    viewBtn.textContent = job.status === 'running' ? 'Attach' : 'View Results';
                    viewBtn.onclick = () => onAttachJob(job.job_id);
                    actions.appendChild(viewBtn);

                    const delBtn = document.createElement('button');
                    delBtn.type = 'button';
                    delBtn.className = 'btn-sm';
                    delBtn.textContent = 'Delete';
                    delBtn.style.background = 'rgba(248, 81, 73, 0.15)';
                    delBtn.style.borderColor = 'rgba(248, 81, 73, 0.45)';
                    delBtn.onclick = () => {
                        fetch(`/api/job/${job.job_id}`, { method: 'DELETE' })
                            .then(() => {
                                if (localStorage.getItem(`nmap_active_job_${scanType}`) === job.job_id) {
                                    localStorage.removeItem(`nmap_active_job_${scanType}`);
                                }
                                loadRecoverableJobs(scanType, onAttachJob);
                            })
                            .catch(err => console.error(err));
                    };
                    actions.appendChild(delBtn);

                    row.appendChild(info);
                    row.appendChild(actions);
                    listEl.appendChild(row);
                });
            })
            .catch(err => console.error(err));
    }

    function escapeHtml(str) {
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    // --- 5. Live System Resource Monitor ---
    function initResourceMonitor() {
        const card = document.getElementById('resource-card');
        if (!card) return;

        const cpuText = document.getElementById('res-cpu-text');
        const cpuBar = document.getElementById('res-cpu-bar');
        const ramText = document.getElementById('res-ram-text');
        const ramBar = document.getElementById('res-ram-bar');
        const coresText = document.getElementById('res-cores-text');
        const activeText = document.getElementById('res-active-text');

        function setBarColor(bar, pct) {
            if (!bar) return;
            if (pct >= 85) {
                bar.style.background = 'linear-gradient(90deg, #d29922, #f85149)';
            } else if (pct >= 65) {
                bar.style.background = 'linear-gradient(90deg, #58a6ff, #d29922)';
            } else {
                bar.style.background = 'linear-gradient(90deg, #2ea043, #58a6ff)';
            }
        }

        function pollResources() {
            fetch('/api/system_resources')
                .then(res => res.json())
                .then(data => {
                    if (data.error) return;
                    const cpu = Number(data.cpu_percent || 0);
                    const ram = Number(data.ram_percent || 0);
                    if (cpuText) cpuText.textContent = `${cpu.toFixed(1)}%`;
                    if (cpuBar) {
                        cpuBar.style.width = `${Math.min(100, cpu)}%`;
                        setBarColor(cpuBar, cpu);
                    }
                    if (ramText) ramText.textContent = `${ram.toFixed(1)}% (${data.ram_used_gb}/${data.ram_total_gb} GB)`;
                    if (ramBar) {
                        ramBar.style.width = `${Math.min(100, ram)}%`;
                        setBarColor(ramBar, ram);
                    }
                    if (coresText) coresText.textContent = `Cores: ${data.cpu_cores}`;
                    if (activeText) activeText.textContent = `Active Scans: ${data.active_scans}`;
                })
                .catch(() => {});
        }

        pollResources();
        setInterval(pollResources, 2000);
    }

    // --- 6. Dashboard Active & Recent Scans Panel ---
    function initDashboardJobs() {
        const panel = document.getElementById('dashboard-jobs-panel');
        const listEl = document.getElementById('dashboard-jobs-list');
        if (!panel || !listEl) return;

        const typeMeta = {
            service: { label: 'Service & SSL', url: '/service' },
            port: { label: 'Open Ports', url: '/ports' },
            ip: { label: 'IP Accessibility', url: '/ip_scan' },
            automator: { label: 'Nmap Automator', url: '/automator' },
        };

        function renderDashboardJobs() {
            fetch('/api/jobs')
                .then(res => res.json())
                .then(data => {
                    const jobs = (data.jobs || []).filter(j => j.total > 0);
                    if (jobs.length === 0) {
                        panel.classList.add('hidden');
                        return;
                    }
                    panel.classList.remove('hidden');
                    listEl.innerHTML = '';

                    jobs.forEach(job => {
                        const meta = typeMeta[job.type] || typeMeta.service;
                        const when = job.updated_at ? new Date(job.updated_at * 1000).toLocaleString() : '';
                        const isResumable = (job.status === 'interrupted' || job.status === 'paused' || job.status === 'aborted') && job.remaining > 0;
                        const badgeClass = job.status === 'completed' || job.status === 'running'
                            ? 'badge-info'
                            : job.status === 'interrupted' || job.status === 'paused'
                                ? 'badge-warning'
                                : 'badge-critical';

                        const row = document.createElement('div');
                        row.className = 'queue-item';

                        const info = document.createElement('div');
                        info.className = 'queue-item-info';
                        info.innerHTML = `
                            <span class="queue-target-name">${escapeHtml(meta.label)}</span>
                            <span class="badge ${badgeClass}">${escapeHtml(job.status)}</span>
                            <span class="text-sm" style="color: var(--text-secondary);">${job.completed}/${job.total} done • ${job.concurrency || 1} parallel${when ? ' • ' + escapeHtml(when) : ''}</span>
                        `;

                        const actions = document.createElement('div');
                        actions.className = 'queue-item-actions';

                        if (isResumable) {
                            const resumeBtn = document.createElement('button');
                            resumeBtn.type = 'button';
                            resumeBtn.className = 'btn-sm';
                            resumeBtn.textContent = `Resume (${job.remaining} left)`;
                            resumeBtn.style.background = 'rgba(46, 160, 67, 0.2)';
                            resumeBtn.style.borderColor = 'rgba(46, 160, 67, 0.5)';
                            resumeBtn.onclick = () => {
                                fetch(`/api/resume_job/${job.job_id}`, {
                                    method: 'POST',
                                    headers: { 'Content-Type': 'application/json' },
                                    body: JSON.stringify({})
                                }).then(() => {
                                    localStorage.setItem(`nmap_active_job_${job.type}`, job.job_id);
                                    window.location.href = meta.url;
                                });
                            };
                            actions.appendChild(resumeBtn);
                        }

                        const openBtn = document.createElement('button');
                        openBtn.type = 'button';
                        openBtn.className = 'btn-sm';
                        openBtn.textContent = job.status === 'running' || job.status === 'paused' ? 'Open Live Scan' : 'View Results';
                        openBtn.style.background = 'rgba(88, 166, 255, 0.2)';
                        openBtn.style.borderColor = 'rgba(88, 166, 255, 0.5)';
                        openBtn.onclick = () => {
                            if (job.status === 'running' || job.status === 'paused') {
                                localStorage.setItem(`nmap_active_job_${job.type}`, job.job_id);
                            } else {
                                sessionStorage.setItem(`nmap_open_job_${job.type}`, job.job_id);
                            }
                            window.location.href = meta.url;
                        };
                        actions.appendChild(openBtn);

                        const delBtn = document.createElement('button');
                        delBtn.type = 'button';
                        delBtn.className = 'btn-sm';
                        delBtn.textContent = 'Delete';
                        delBtn.style.background = 'rgba(248, 81, 73, 0.15)';
                        delBtn.style.borderColor = 'rgba(248, 81, 73, 0.45)';
                        delBtn.onclick = () => {
                            fetch(`/api/job/${job.job_id}`, { method: 'DELETE' })
                                .then(() => {
                                    if (localStorage.getItem(`nmap_active_job_${job.type}`) === job.job_id) {
                                        localStorage.removeItem(`nmap_active_job_${job.type}`);
                                    }
                                    renderDashboardJobs();
                                })
                                .catch(err => console.error(err));
                        };
                        actions.appendChild(delBtn);

                        row.appendChild(info);
                        row.appendChild(actions);
                        listEl.appendChild(row);
                    });
                })
                .catch(() => {});
        }

        renderDashboardJobs();
        setInterval(renderDashboardJobs, 2500);
    }

    document.addEventListener('DOMContentLoaded', initResourceMonitor);
    document.addEventListener('DOMContentLoaded', initDashboardJobs);

    global.ScanQueueUI = {
        renderTargetQueue,
        updateLiveCliTabs,
        downloadSinglePng,
        downloadBulkHtmlZip,
        downloadBulkPngZip,
        downloadBulkPngSeparate,
        loadRecoverableJobs,
    };
})(window);
