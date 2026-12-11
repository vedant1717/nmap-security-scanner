(function (global) {
    'use strict';

    // --- 1. Ongoing & Upcoming Target Queue UI & Request ID Tabs ---
    let selectedRequestId = 'ALL';

    function collectRequestIds(data) {
        const counts = {};
        const order = [];
        const addItem = (reqId, kind) => {
            if (!reqId) return;
            if (!counts[reqId]) {
                counts[reqId] = { completed: 0, total: 0 };
                order.push(reqId);
            }
            counts[reqId].total += 1;
            if (kind === 'done') counts[reqId].completed += 1;
        };
        (data.results || []).forEach(r => addItem(r.request_id, 'done'));
        (data.active_targets || []).forEach(a => addItem(a.request_id, 'active'));
        (data.upcoming_targets || []).forEach(u => addItem(u.request_id, 'upcoming'));
        return { order, counts };
    }

    function applyRequestIdFilter(data, scanCountEl, progressBarEl, resultsBodyEl, onRefresh) {
        const tabsEl = document.getElementById('request-id-tabs');
        const { order, counts } = collectRequestIds(data);

        if (!order.length) {
            selectedRequestId = 'ALL';
            if (tabsEl) {
                tabsEl.innerHTML = '';
                tabsEl.classList.add('hidden');
            }
            if (resultsBodyEl) {
                Array.from(resultsBodyEl.children).forEach(tr => tr.classList.remove('hidden'));
            }
            return;
        }

        if (selectedRequestId !== 'ALL' && !counts[selectedRequestId]) {
            selectedRequestId = 'ALL';
        }

        if (tabsEl) {
            tabsEl.classList.remove('hidden');
            tabsEl.innerHTML = '';

            const allBtn = document.createElement('button');
            allBtn.type = 'button';
            allBtn.className = 'live-tab-btn' + (selectedRequestId === 'ALL' ? ' active' : '');
            allBtn.textContent = `All Request IDs (${data.completed}/${data.total})`;
            allBtn.onclick = () => {
                selectedRequestId = 'ALL';
                applyRequestIdFilter(data, scanCountEl, progressBarEl, resultsBodyEl, onRefresh);
                renderTargetQueue(data.job_id || '', data, onRefresh);
            };
            tabsEl.appendChild(allBtn);

            order.forEach(reqId => {
                const c = counts[reqId];
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'live-tab-btn' + (selectedRequestId === reqId ? ' active' : '');
                btn.textContent = `${reqId} (${c.completed}/${c.total})`;
                btn.onclick = () => {
                    selectedRequestId = reqId;
                    applyRequestIdFilter(data, scanCountEl, progressBarEl, resultsBodyEl, onRefresh);
                    renderTargetQueue(data.job_id || '', data, onRefresh);
                };
                tabsEl.appendChild(btn);
            });
        }

        if (selectedRequestId !== 'ALL' && counts[selectedRequestId]) {
            const c = counts[selectedRequestId];
            if (scanCountEl) scanCountEl.textContent = `${c.completed} / ${c.total}`;
            if (progressBarEl) progressBarEl.style.width = `${c.total > 0 ? (c.completed / c.total) * 100 : 0}%`;
        } else {
            if (scanCountEl) scanCountEl.textContent = `${data.completed} / ${data.total}`;
            if (progressBarEl) progressBarEl.style.width = `${data.total > 0 ? (data.completed / data.total) * 100 : 0}%`;
        }

        if (resultsBodyEl) {
            Array.from(resultsBodyEl.children).forEach(tr => {
                const rowReq = tr.dataset.requestId || '';
                if (selectedRequestId === 'ALL' || rowReq === selectedRequestId) {
                    tr.classList.remove('hidden');
                } else {
                    tr.classList.add('hidden');
                }
            });
        }
    }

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

        const allActive = data.active_targets || [];
        const allUpcoming = data.upcoming_targets || [];
        const active = selectedRequestId === 'ALL'
            ? allActive
            : allActive.filter(a => (a.request_id || '') === selectedRequestId);
        const upcoming = selectedRequestId === 'ALL'
            ? allUpcoming
            : allUpcoming.filter(u => (u.request_id || '') === selectedRequestId);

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
        if (scanType === 'gobuster') {
            return lines.map(line => {
                if (line.includes('(Status: 200)') || line.includes('(Status: 204)')) {
                    return { text: line, color: '#34d399', bold: true };
                }
                if (line.includes('(Status: 301)') || line.includes('(Status: 302)') || line.includes('(Status: 307)') || line.includes('(Status: 401)') || line.includes('(Status: 403)')) {
                    return { text: line, color: '#58a6ff', bold: true };
                }
                if (line.includes('CRITICAL') || line.includes('ERROR:')) {
                    return { text: line, color: '#ff5555', bold: true };
                }
                return { text: line, color: '#c9d1d9', bold: false };
            });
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

    const MODULE_NAMES = {
        service: 'Service_SSL',
        port: 'Open_Ports',
        ip: 'IP_Accessibility',
        automator: 'Nmap_Automator',
        gobuster: 'Gobuster',
    };

    function getPngFilename(scanType, res) {
        const modName = MODULE_NAMES[scanType] || 'Scan';
        const safeIp = (res.ip || 'target').replace(/[^A-Za-z0-9_\-]/g, '_');
        const safeReq = (res.request_id || '').trim().replace(/[^A-Za-z0-9_\-]/g, '_').replace(/^_+|_+$/g, '');
        let base = safeReq ? `${safeReq}_${modName}_${safeIp}` : `${modName}_${safeIp}`;
        if (scanType === 'service' && res.port) {
            const safePort = String(res.port).replace(/[^A-Za-z0-9_\-]/g, '_');
            base = `${base}_${safePort}`;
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
                        : scanType === 'gobuster'
                            ? `Gobuster Directory Scan Result for ${res.ip}`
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

            const headerHeight = res.linked_info ? 112 : 90;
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

            let metaY = padding + 46;
            if (res.linked_info) {
                ctx.fillStyle = '#58a6ff';
                ctx.font = '13px monospace';
                ctx.fillText(`Linked: ${String(res.linked_info).slice(0, 120)}`, padding, metaY);
                metaY += 22;
            }

            ctx.fillStyle = '#8b949e';
            ctx.font = '13px monospace';
            const cmdText = `Command: ${(res.command || '').slice(0, 120)}`;
            ctx.fillText(cmdText, padding, metaY);

            ctx.strokeStyle = '#30363d';
            ctx.beginPath();
            ctx.moveTo(padding, metaY + 18);
            ctx.lineTo(width - padding, metaY + 18);
            ctx.stroke();

            let y = metaY + 46;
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

    async function downloadGroupedZips(items, moduleName, formatLabel, jobId, splitEnabled) {
        const groups = {};
        const groupOrder = [];
        items.forEach(item => {
            const key = item.request_id || '';
            if (!groups[key]) {
                groups[key] = [];
                groupOrder.push(key);
            }
            groups[key].push(item);
        });

        const mod = moduleName || 'Scan';
        const hasNamedGroups = groupOrder.some(k => k !== '');
        for (let g = 0; g < groupOrder.length; g++) {
            const reqId = groupOrder[g];
            const safeReq = reqId ? reqId.replace(/[^A-Za-z0-9_\-]/g, '_').replace(/^_+|_+$/g, '') : '';
            const baseName = hasNamedGroups && safeReq
                ? `${safeReq}_${mod}_${formatLabel}`
                : `${mod}_${formatLabel}_${(jobId || 'scan').slice(0, 8)}`;
            await downloadEntriesAsZips(groups[reqId], baseName, Boolean(splitEnabled));
            if (g + 1 < groupOrder.length) {
                await new Promise(r => setTimeout(r, 400));
            }
        }
    }

    function downloadBulkHtmlZip(jobId, selectedIds, splitEnabled) {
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
                data: encoder.encode(f.content || ''),
                request_id: f.request_id || ''
            }));
            await downloadGroupedZips(entries, data.module_name || 'Scan', 'HTML', jobId, splitEnabled);
        })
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
            const reqId = res.request_id || '';
            const dedupeKey = `${reqId}::${name}`;
            if (used[dedupeKey]) {
                used[dedupeKey] += 1;
                name = name.replace(/\.png$/, `_${used[dedupeKey]}.png`);
            } else {
                used[dedupeKey] = 1;
            }
            const buf = new Uint8Array(await blob.arrayBuffer());
            entries.push({ name, data: buf, blob, request_id: reqId });
        }
        return entries;
    }

    async function downloadBulkPngZip(scanType, results, selectedIds, jobId, splitEnabled) {
        const entries = await buildPngEntries(scanType, results, selectedIds);
        if (!entries.length) return;
        await downloadGroupedZips(entries, MODULE_NAMES[scanType] || 'Scan', 'PNG', jobId, splitEnabled);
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

    // --- 5. Aligned Left/Right Monitoring Docks + Toggle Controls ---
    function initResourceMonitor() {
        const resourceCard = document.getElementById('resource-card');
        const mainContainer = document.querySelector('.container');
        if (!resourceCard || !mainContainer) return;

        const defaultVis = {
            resources: true,
            daemons: true,
            network: true,
            speed: true,
            findings: true,
        };
        let vis = Object.assign({}, defaultVis);
        try {
            const saved = JSON.parse(localStorage.getItem('nmap_monitor_vis') || '{}');
            vis = Object.assign({}, defaultVis, saved);
        } catch (e) {}

        // Build 3-column workspace shell around .container
        const shell = document.createElement('div');
        shell.className = 'workspace-shell';
        const leftDock = document.createElement('aside');
        leftDock.className = 'side-dock side-dock-left';
        const rightDock = document.createElement('aside');
        rightDock.className = 'side-dock side-dock-right';

        mainContainer.parentNode.insertBefore(shell, mainContainer);
        shell.appendChild(leftDock);
        shell.appendChild(mainContainer);
        shell.appendChild(rightDock);

        // Build Monitor Toggle Bar right above workspace-shell
        const toggleBar = document.createElement('div');
        toggleBar.className = 'monitor-toggle-bar';
        toggleBar.innerHTML = `<span class="monitor-toggle-label">Monitors:</span>`;
        const cardDefs = [
            { key: 'network', label: 'Network' },
            { key: 'speed', label: 'Speed & ETA' },
            { key: 'findings', label: 'Live Findings' },
            { key: 'resources', label: 'System Resources' },
            { key: 'daemons', label: 'Nmap Daemons' },
        ];
        const toggleBtns = {};
        cardDefs.forEach(def => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'monitor-toggle-btn';
            btn.textContent = def.label;
            btn.onclick = () => {
                vis[def.key] = !vis[def.key];
                localStorage.setItem('nmap_monitor_vis', JSON.stringify(vis));
                applyVisibility();
            };
            toggleBtns[def.key] = btn;
            toggleBar.appendChild(btn);
        });
        shell.parentNode.insertBefore(toggleBar, shell);

        // Enhance #resource-card header with hide button and move to rightDock
        const resHeader = resourceCard.querySelector('h4');
        if (resHeader) {
            const headerDiv = document.createElement('div');
            headerDiv.className = 'monitor-card-header';
            headerDiv.innerHTML = `<span class="monitor-card-title"><span class="live-dot"></span>System Resources</span>`;
            const hideBtn = document.createElement('button');
            hideBtn.type = 'button';
            hideBtn.className = 'card-hide-btn';
            hideBtn.title = 'Hide card';
            hideBtn.innerHTML = '&times;';
            hideBtn.onclick = () => { vis.resources = false; localStorage.setItem('nmap_monitor_vis', JSON.stringify(vis)); applyVisibility(); };
            headerDiv.appendChild(hideBtn);
            resourceCard.replaceChild(headerDiv, resHeader);
        }
        rightDock.appendChild(resourceCard);

        // Helper to build a monitor card
        function makeCard(id, key, title, bodyHtml) {
            const el = document.createElement('div');
            el.id = id;
            el.className = 'monitor-card';
            el.innerHTML = `
                <div class="monitor-card-header">
                    <span class="monitor-card-title">${title}</span>
                    <button type="button" class="card-hide-btn" title="Hide card">&times;</button>
                </div>
                ${bodyHtml}
            `;
            el.querySelector('.card-hide-btn').onclick = () => {
                vis[key] = false;
                localStorage.setItem('nmap_monitor_vis', JSON.stringify(vis));
                applyVisibility();
            };
            return el;
        }

        // Right Dock Card 2: Active Nmap Processes & Health
        const daemonCard = makeCard(
            'daemon-card',
            'daemons',
            `<span class="live-dot" style="background: var(--accent-indigo);"></span>Active Nmap Daemons`,
            `
            <div style="display:flex; justify-content:space-between; font-size:0.78rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                <span>Running Workers</span>
                <span id="daemon-count-badge" class="mono" style="color:var(--text-primary); font-weight:600;">0</span>
            </div>
            <div id="daemon-list" class="daemon-list"><div class="queue-empty" style="font-size:0.76rem;">No active Nmap daemons</div></div>
            `
        );
        rightDock.appendChild(daemonCard);

        // Left Dock Card 1: Live Network Throughput
        const networkCard = makeCard(
            'network-card',
            'network',
            `Live Network I/O`,
            `
            <div class="monitor-stat-row"><span class="monitor-stat-label">Download (RX)</span><span class="monitor-stat-val" id="net-rx-rate">0.0 KB/s</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Upload (TX)</span><span class="monitor-stat-val" id="net-tx-rate">0.0 KB/s</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Total RX / TX</span><span class="monitor-stat-val" id="net-totals">0 / 0 MB</span></div>
            `
        );
        leftDock.appendChild(networkCard);

        // Left Dock Card 2: Scan Speed & ETA
        const speedCard = makeCard(
            'speed-card',
            'speed',
            `Scan Speed & ETA`,
            `
            <div class="monitor-stat-row"><span class="monitor-stat-label">Throughput</span><span class="monitor-stat-val" id="speed-rate">0.0 / min</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Progress</span><span class="monitor-stat-val" id="speed-progress">0 / 0</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Est. ETA</span><span class="monitor-stat-val" id="speed-eta">--</span></div>
            `
        );
        leftDock.appendChild(speedCard);

        // Left Dock Card 3: Live Findings & Status Counter
        const findingsCard = makeCard(
            'findings-card',
            'findings',
            `Live Findings Counter`,
            `
            <div class="monitor-stat-row"><span class="monitor-stat-label">Critical / Vulns</span><span class="monitor-stat-val" style="color:var(--critical-color);" id="find-critical">0</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Open Port Hosts</span><span class="monitor-stat-val" style="color:var(--accent-blue);" id="find-open">0</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Accessible / Clean</span><span class="monitor-stat-val" style="color:var(--accent-emerald);" id="find-clean">0</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">DNS Failed</span><span class="monitor-stat-val" style="color:var(--warning-color);" id="find-dns">0</span></div>
            <div class="monitor-stat-row"><span class="monitor-stat-label">Aborted / Skipped</span><span class="monitor-stat-val" id="find-aborted">0</span></div>
            `
        );
        leftDock.appendChild(findingsCard);

        const cardEls = {
            resources: resourceCard,
            daemons: daemonCard,
            network: networkCard,
            speed: speedCard,
            findings: findingsCard,
        };

        function applyVisibility() {
            Object.keys(cardEls).forEach(k => {
                cardEls[k].classList.toggle('hidden', !vis[k]);
                if (toggleBtns[k]) toggleBtns[k].classList.toggle('active', Boolean(vis[k]));
            });
            const hasLeft = Boolean(vis.network || vis.speed || vis.findings);
            const hasRight = Boolean(vis.resources || vis.daemons);
            leftDock.classList.toggle('hidden', !hasLeft);
            rightDock.classList.toggle('hidden', !hasRight);
            shell.classList.toggle('no-left-dock', !hasLeft);
            shell.classList.toggle('no-right-dock', !hasRight);
        }
        applyVisibility();

        const cpuText = document.getElementById('res-cpu-text');
        const cpuBar = document.getElementById('res-cpu-bar');
        const ramText = document.getElementById('res-ram-text');
        const ramBar = document.getElementById('res-ram-bar');
        const coresText = document.getElementById('res-cores-text');
        const activeText = document.getElementById('res-active-text');
        const daemonList = document.getElementById('daemon-list');
        const daemonCountBadge = document.getElementById('daemon-count-badge');

        function setBarColor(bar, pct) {
            if (!bar) return;
            if (pct >= 85) {
                bar.style.background = 'linear-gradient(90deg, #fbbf24, #f87171)';
            } else if (pct >= 65) {
                bar.style.background = 'linear-gradient(90deg, #38bdf8, #fbbf24)';
            } else {
                bar.style.background = 'linear-gradient(90deg, #10b981, #38bdf8)';
            }
        }

        function formatEta(secs) {
            if (secs === null || secs === undefined) return '--';
            if (secs < 60) return `${secs}s`;
            const m = Math.floor(secs / 60);
            const s = secs % 60;
            return `${m}m ${s}s`;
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

                    const daemons = data.daemons || [];
                    if (daemonCountBadge) daemonCountBadge.textContent = daemons.length;
                    if (daemonList) {
                        if (daemons.length === 0) {
                            daemonList.innerHTML = '<div class="queue-empty" style="font-size:0.76rem;">No active Nmap daemons</div>';
                        } else {
                            daemonList.innerHTML = daemons.map(d => {
                                const pidStr = d.pid ? `PID ${d.pid} • ` : '';
                                return `
                                    <div class="daemon-row" title="${escapeHtml(d.target)} (${escapeHtml(d.health)})">
                                        <span class="daemon-target"><span class="health-dot health-${escapeHtml(d.health)}"></span>${escapeHtml(d.target)}</span>
                                        <span class="daemon-meta">${pidStr}${d.elapsed}s</span>
                                    </div>
                                `;
                            }).join('');
                        }
                    }

                    if (data.network) {
                        const rxEl = document.getElementById('net-rx-rate');
                        const txEl = document.getElementById('net-tx-rate');
                        const totEl = document.getElementById('net-totals');
                        if (rxEl) rxEl.textContent = `${data.network.rx_kbps} KB/s`;
                        if (txEl) txEl.textContent = `${data.network.tx_kbps} KB/s`;
                        if (totEl) totEl.textContent = `${data.network.rx_total_mb} / ${data.network.tx_total_mb} MB`;
                    }

                    if (data.speed_eta) {
                        const rateEl = document.getElementById('speed-rate');
                        const progEl = document.getElementById('speed-progress');
                        const etaEl = document.getElementById('speed-eta');
                        if (rateEl) rateEl.textContent = `${data.speed_eta.targets_per_min} / min`;
                        if (progEl) progEl.textContent = `${data.speed_eta.completed} / ${data.speed_eta.total}`;
                        if (etaEl) etaEl.textContent = formatEta(data.speed_eta.eta_seconds);
                    }

                    if (data.findings_summary) {
                        const fs = data.findings_summary;
                        const cEl = document.getElementById('find-critical');
                        const oEl = document.getElementById('find-open');
                        const clEl = document.getElementById('find-clean');
                        const dEl = document.getElementById('find-dns');
                        const aEl = document.getElementById('find-aborted');
                        if (cEl) cEl.textContent = fs.critical;
                        if (oEl) oEl.textContent = fs.open_ports;
                        if (clEl) clEl.textContent = fs.accessible_clean;
                        if (dEl) dEl.textContent = fs.dns_failed;
                        if (aEl) aEl.textContent = fs.aborted_skipped;
                    }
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
            gobuster: { label: 'Gobuster Dir Scan', url: '/gobuster' },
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
        applyRequestIdFilter,
        updateLiveCliTabs,
        downloadSinglePng,
        downloadBulkHtmlZip,
        downloadBulkPngZip,
        downloadBulkPngSeparate,
        loadRecoverableJobs,
    };
})(window);
