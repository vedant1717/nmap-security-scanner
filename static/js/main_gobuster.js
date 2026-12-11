document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');
    const browseBtn = document.getElementById('browse-btn');
    const startFileScanBtn = document.getElementById('start-file-scan-btn');
    const selectedFileLabel = document.getElementById('selected-file-label');
    const manualIpsInput = document.getElementById('manual-ips');
    const concurrencyInput = document.getElementById('concurrency-input');
    const startManualBtn = document.getElementById('start-manual-btn');
    const uploadError = document.getElementById('upload-error');

    const wordlistInput = document.getElementById('wordlist-file');
    const extensionsInput = document.getElementById('gobuster-extensions');
    const statusCodesInput = document.getElementById('gobuster-status-codes');
    const threadsInput = document.getElementById('gobuster-threads');
    const recursiveCheckbox = document.getElementById('gobuster-recursive');
    const maxDepthSelect = document.getElementById('gobuster-max-depth');
    const suggestBtn = document.getElementById('suggest-wordlists-btn');
    const suggestionBox = document.getElementById('wordlist-suggestion-box');
    const suggestionReasons = document.getElementById('wordlist-suggestion-reasons');
    const applySuggestionBtn = document.getElementById('apply-suggestion-btn');
    let lastSuggestion = null;

    const uploadSection = document.getElementById('upload-section');
    const progressSection = document.getElementById('progress-section');
    const resultsSection = document.getElementById('results-section');

    const progressBar = document.getElementById('progress-bar-fill');
    const scanCount = document.getElementById('scan-count');
    const scanStatusText = document.getElementById('scan-status-text');

    const resultsBody = document.getElementById('results-body');
    const downloadBtn = document.getElementById('download-btn');
    const downloadBulkHtmlBtn = document.getElementById('download-bulk-html-btn');
    const downloadBulkPngBtn = document.getElementById('download-bulk-png-btn');
    const downloadBulkPngSepBtn = document.getElementById('download-bulk-png-sep-btn');
    const zipSplitterWrap = document.getElementById('zip-splitter-wrap');
    const zipSplitterToggle = document.getElementById('zip-splitter-toggle');
    const selectAllCheckbox = document.getElementById('select-all-results');

    const pauseBtn = document.getElementById('pause-btn');
    const resumeBtn = document.getElementById('resume-btn');
    const abortBtn = document.getElementById('abort-btn');
    const skipBtn = document.getElementById('skip-btn');
    const liveBtn = document.getElementById('live-btn');
    const troubleshootBtn = document.getElementById('troubleshoot-btn');
    const scanActions = document.getElementById('scan-actions');

    const rawModal = document.getElementById('raw-modal');
    const closeModal = document.getElementById('close-modal');
    const modalCommand = document.getElementById('modal-command');
    const modalOutput = document.getElementById('modal-output');

    const tsModal = document.getElementById('ts-modal');
    const closeTsModal = document.getElementById('close-ts-modal');
    const tsTarget = document.getElementById('ts-target');
    const tsElapsed = document.getElementById('ts-elapsed');
    const tsDiagnostic = document.getElementById('ts-diagnostic');
    const tsRestartBtn = document.getElementById('ts-restart-btn');
    let tsInterval = null;

    const liveModal = document.getElementById('live-modal');
    const closeLiveModal = document.getElementById('close-live-modal');
    const liveTabs = document.getElementById('live-tabs');
    const liveOutput = document.getElementById('live-output');
    let liveInterval = null;

    let currentJobId = null;
    let pollInterval = null;
    let latestResults = [];
    let pendingFile = null;
    const scanDataStore = {};

    function getSelectedResultIds() {
        return Array.from(document.querySelectorAll('.result-select:checked'))
            .map(cb => cb.dataset.id)
            .filter(Boolean);
    }

    if (selectAllCheckbox) {
        selectAllCheckbox.addEventListener('change', () => {
            document.querySelectorAll('.result-select').forEach(cb => {
                cb.checked = selectAllCheckbox.checked;
            });
        });
    }

    if (downloadBulkHtmlBtn) {
        downloadBulkHtmlBtn.onclick = () => {
            const split = zipSplitterToggle ? zipSplitterToggle.checked : false;
            if (currentJobId) ScanQueueUI.downloadBulkHtmlZip(currentJobId, getSelectedResultIds(), split);
        };
    }

    if (downloadBulkPngBtn) {
        downloadBulkPngBtn.onclick = () => {
            const split = zipSplitterToggle ? zipSplitterToggle.checked : false;
            if (currentJobId) ScanQueueUI.downloadBulkPngZip('gobuster', latestResults, getSelectedResultIds(), currentJobId, split);
        };
    }

    if (downloadBulkPngSepBtn) {
        downloadBulkPngSepBtn.onclick = () => {
            if (currentJobId) ScanQueueUI.downloadBulkPngSeparate('gobuster', latestResults, getSelectedResultIds());
        };
    }

    function attachJob(jobId) {
        currentJobId = jobId;
        localStorage.setItem('nmap_active_job_gobuster', jobId);
        uploadSection.classList.add('hidden');
        progressSection.classList.remove('hidden');
        scanActions.classList.remove('hidden');
        startPolling();
    }

    if (window.ScanQueueUI) {
        ScanQueueUI.loadRecoverableJobs('gobuster', attachJob);
    }

    browseBtn.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length) handleFile(e.target.files[0]);
    });
    dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
    dropZone.addEventListener('dragleave', (e) => { e.preventDefault(); dropZone.classList.remove('dragover'); });
    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });

    function getConcurrency() {
        const val = parseInt(concurrencyInput ? concurrencyInput.value : '1', 10);
        if (isNaN(val) || val < 1) return 1;
        return Math.min(val, 50);
    }

    function appendGobusterOptions(formData) {
        formData.append('concurrency', getConcurrency());
        formData.append('extensions', extensionsInput ? extensionsInput.value.trim() : '');
        formData.append('status_codes', statusCodesInput ? statusCodesInput.value.trim() : '200,204,301,302,307,401,403');
        formData.append('threads', threadsInput ? threadsInput.value.trim() : '10');
        formData.append('recursive', recursiveCheckbox && recursiveCheckbox.checked ? 'true' : 'false');
        formData.append('max_depth', maxDepthSelect ? maxDepthSelect.value : '2');
        document.querySelectorAll('.wordlist-preset-cb:checked').forEach(cb => {
            formData.append('wordlist_presets', cb.value);
        });
        if (wordlistInput && wordlistInput.files && wordlistInput.files.length > 0) {
            for (const f of wordlistInput.files) {
                formData.append('wordlist_file', f);
            }
        }
    }

    function submitGobusterScan(formData) {
        uploadError.classList.add('hidden');
        uploadSection.classList.add('hidden');
        progressSection.classList.remove('hidden');
        scanActions.classList.remove('hidden');
        pauseBtn.classList.remove('hidden');
        resumeBtn.classList.add('hidden');

        fetch('/api/upload_gobuster', {
            method: 'POST',
            body: formData
        })
        .then(res => res.json())
        .then(data => {
            if (data.error) {
                showUploadSection();
                showError(data.error);
            } else {
                currentJobId = data.job_id;
                localStorage.setItem('nmap_active_job_gobuster', currentJobId);
                startPolling();
            }
        })
        .catch(() => {
            showUploadSection();
            showError("Network error: Could not contact server.");
        });
    }

    function applySuggestedWordlists(sugg) {
        if (!sugg) return;
        const recSet = new Set(sugg.recommended || []);
        document.querySelectorAll('.wordlist-preset-cb').forEach(cb => {
            cb.checked = recSet.has(cb.value);
        });
        if (sugg.suggested_extensions && extensionsInput && !extensionsInput.value.trim()) {
            extensionsInput.value = sugg.suggested_extensions;
        }
    }

    function runWordlistSuggestion(autoApply = false) {
        const targetsText = manualIpsInput ? manualIpsInput.value.trim() : '';
        if (!targetsText && !pendingFile) {
            if (!autoApply) showError("Enter targets or select a CSV/Excel file first to get smart wordlist suggestions.");
            return;
        }
        if (suggestBtn) suggestBtn.textContent = 'Analyzing...';
        const fd = new FormData();
        if (pendingFile && !targetsText) {
            fd.append('file', pendingFile);
        } else {
            fd.append('targets_text', targetsText);
        }
        fetch('/api/suggest_wordlists', { method: 'POST', body: fd })
            .then(r => r.json())
            .then(data => {
                if (suggestBtn) suggestBtn.textContent = 'Smart Suggest Wordlists';
                if (data.error || !data.recommended) return;
                lastSuggestion = data;
                if (suggestionBox && suggestionReasons) {
                    suggestionBox.classList.remove('hidden');
                    const countLine = data.targets_analyzed ? `<div><strong>Analyzed:</strong> ${data.targets_analyzed} unique target(s)</div>` : '';
                    const extNote = data.suggested_extensions ? `<div><strong>Suggested Extensions:</strong> <code>${data.suggested_extensions}</code></div>` : '';
                    suggestionReasons.innerHTML = countLine + data.reasons.map(r => `<div>• ${r}</div>`).join('') + extNote;
                }
                if (autoApply) applySuggestedWordlists(data);
            })
            .catch(() => {
                if (suggestBtn) suggestBtn.textContent = 'Smart Suggest Wordlists';
            });
    }

    if (suggestBtn) suggestBtn.addEventListener('click', () => runWordlistSuggestion(true));
    if (applySuggestionBtn) applySuggestionBtn.addEventListener('click', () => applySuggestedWordlists(lastSuggestion));
    if (manualIpsInput) {
        let suggestTimer = null;
        manualIpsInput.addEventListener('input', () => {
            clearTimeout(suggestTimer);
            suggestTimer = setTimeout(() => {
                if (manualIpsInput.value.trim().length >= 4) runWordlistSuggestion(true);
            }, 800);
        });
    }

    if (startManualBtn) {
        startManualBtn.addEventListener('click', () => {
            const targetsText = manualIpsInput ? manualIpsInput.value.trim() : '';
            if (!targetsText) {
                showError("Please enter at least one URL or IP address.");
                return;
            }
            const formData = new FormData();
            formData.append('targets_text', targetsText);
            appendGobusterOptions(formData);
            submitGobusterScan(formData);
        });
    }

    if (startFileScanBtn) {
        startFileScanBtn.addEventListener('click', () => {
            if (!pendingFile) {
                showError("Please select a CSV or Excel (.xlsx) file first.");
                return;
            }
            const formData = new FormData();
            formData.append('file', pendingFile);
            appendGobusterOptions(formData);
            submitGobusterScan(formData);
        });
    }

    function handleFile(file) {
        uploadError.classList.add('hidden');
        const lower = file.name.toLowerCase();
        if (!lower.endsWith('.csv') && !lower.endsWith('.xlsx')) {
            showError("Please upload a CSV or Excel (.xlsx) file.");
            return;
        }
        pendingFile = file;
        if (selectedFileLabel) {
            selectedFileLabel.textContent = `Selected: ${file.name} — review smart suggestions below, then click Start File Scan.`;
            selectedFileLabel.classList.remove('hidden');
        }
        if (startFileScanBtn) startFileScanBtn.classList.remove('hidden');
        runWordlistSuggestion(true);
    }

    function showUploadSection() {
        uploadSection.classList.remove('hidden');
        progressSection.classList.add('hidden');
        resultsSection.classList.add('hidden');
    }

    function showError(msg) {
        uploadError.textContent = msg;
        uploadError.classList.remove('hidden');
    }

    function pollOnce() {
        if (!currentJobId) return;
        fetch(`/api/status/${currentJobId}`)
            .then(res => res.json())
            .then(data => {
                if (data.error) {
                    clearInterval(pollInterval);
                    return;
                }
                updateProgress(data);
            })
            .catch(err => console.error(err));
    }

    function startPolling() {
        if (pollInterval) clearInterval(pollInterval);
        resultsBody.innerHTML = '';
        latestResults = [];
        if (selectAllCheckbox) selectAllCheckbox.checked = false;
        resultsSection.classList.remove('hidden');
        pollOnce();
        pollInterval = setInterval(pollOnce, 2000);
    }

    function updateProgress(data) {
        const { total, completed, results, status, active_targets } = data;
        latestResults = results || [];

        scanCount.textContent = `${completed} / ${total}`;
        progressBar.style.width = `${total > 0 ? (completed / total) * 100 : 0}%`;

        if (results.length > 0) {
            if (zipSplitterWrap) zipSplitterWrap.classList.remove('hidden');
            if (downloadBulkHtmlBtn) downloadBulkHtmlBtn.classList.remove('hidden');
            if (downloadBulkPngBtn) downloadBulkPngBtn.classList.remove('hidden');
            if (downloadBulkPngSepBtn) downloadBulkPngSepBtn.classList.remove('hidden');
        }

        if (window.ScanQueueUI) {
            ScanQueueUI.renderTargetQueue(currentJobId, data, pollOnce);
        }

        if (status === 'completed' || status === 'aborted' || status === 'interrupted') {
            clearInterval(pollInterval);
            if (status === 'completed' || status === 'aborted') {
                localStorage.removeItem('nmap_active_job_gobuster');
            }
            scanStatusText.textContent = status === 'completed' ? "Scan Completed!" : (status === 'interrupted' ? "Scan Interrupted." : "Scan Aborted.");
            scanActions.classList.add('hidden');
            downloadBtn.classList.remove('hidden');
            downloadBtn.onclick = () => {
                window.location.href = `/api/download_gobuster/${currentJobId}`;
            };
            if (skipBtn) skipBtn.classList.add('hidden');
            if (troubleshootBtn) troubleshootBtn.classList.add('hidden');
            if (liveBtn) liveBtn.classList.add('hidden');
        } else if (status === 'paused') {
            scanStatusText.textContent = "Scan Paused";
            pauseBtn.classList.add('hidden');
            resumeBtn.classList.remove('hidden');
            if (skipBtn) skipBtn.classList.add('hidden');
            if (troubleshootBtn) troubleshootBtn.classList.add('hidden');
            if (liveBtn) liveBtn.classList.add('hidden');
        } else {
            if (active_targets && active_targets.length > 0) {
                const labels = active_targets.map(t => typeof t === 'string' ? t : t.target);
                const preview = labels.slice(0, 4).join(', ') + (labels.length > 4 ? ` (+${labels.length - 4} more)` : '');
                scanStatusText.textContent = `Scanning (${labels.length} parallel): ${preview}`;
            } else {
                scanStatusText.textContent = "Scanning...";
            }
            pauseBtn.classList.remove('hidden');
            resumeBtn.classList.add('hidden');
            if (skipBtn) skipBtn.classList.remove('hidden');
            if (troubleshootBtn) troubleshootBtn.classList.remove('hidden');
            if (liveBtn) liveBtn.classList.remove('hidden');
        }

        const currentRowsCount = resultsBody.children.length;
        if (results.length > currentRowsCount) {
            for (let i = currentRowsCount; i < results.length; i++) {
                const res = results[i];
                const key = `${res.ip}_${i}`;
                scanDataStore[key] = res;

                const tr = document.createElement('tr');
                tr.dataset.requestId = res.request_id || '';

                const checkTd = document.createElement('td');
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.className = 'result-select';
                cb.dataset.id = res.id || '';
                checkTd.appendChild(cb);

                const targetTd = document.createElement('td');
                const reqBadge = res.request_id ? `<div><span class="badge badge-info" style="font-size:0.72rem;">${res.request_id}</span></div>` : '';
                const linkedLine = res.linked_info ? `<div class="text-sm" style="color: var(--accent-blue);">${res.linked_info}</div>` : '';
                targetTd.innerHTML = `${reqBadge}<strong>${res.ip}</strong>${linkedLine}`;

                const dirsTd = document.createElement('td');
                if (!res.accessible_dirs || res.accessible_dirs.includes('No accessible') || res.accessible_dirs.includes('unreachable') || res.accessible_dirs.includes('Error')) {
                    dirsTd.innerHTML = `<span class="badge badge-warning">${res.accessible_dirs || 'None'}</span>`;
                } else {
                    const baseUrl = (res.base_url || (String(res.ip).startsWith('http') ? res.ip : `https://${res.ip}`)).replace(/\/+$/, '');
                    const items = res.accessible_dirs.split(',').map(d => {
                        const label = d.trim();
                        const pathMatch = label.match(/^(\/[^\s(]*)/);
                        const path = pathMatch ? pathMatch[1] : '';
                        if (path) {
                            const href = `${baseUrl}${path}`;
                            return `<a href="${href}" target="_blank" rel="noopener noreferrer" title="Open ${href}" class="badge badge-info dir-link-badge" style="background: rgba(16,185,129,0.14); border-color: rgba(16,185,129,0.45); color: #34d399;">${label} ↗</a>`;
                        }
                        return `<span class="badge badge-info" style="background: rgba(16,185,129,0.14); border-color: rgba(16,185,129,0.45); color: #34d399;">${label}</span>`;
                    }).join(' ');
                    dirsTd.innerHTML = `<div style="display:flex; flex-wrap:wrap; gap:5px;">${items}</div>`;
                }

                const findingsTd = document.createElement('td');
                findingsTd.innerHTML = (res.findings || '').split('\n').filter(Boolean).slice(0, 6).map(item => {
                    let cls = 'badge-info';
                    if (item.includes('CRITICAL')) cls = 'badge-critical';
                    else if (item.includes('WARNING')) cls = 'badge-warning';
                    return `<div style="margin-bottom: 0.35rem;"><span class="badge ${cls}" style="display:inline-block; text-align:left; white-space:normal;">${item}</span></div>`;
                }).join('');

                const actionTd = document.createElement('td');
                const viewBtn = document.createElement('button');
                viewBtn.className = 'btn-sm';
                viewBtn.textContent = 'View Modal';
                viewBtn.style.marginRight = '0.5rem';
                viewBtn.onclick = () => openModal(key);

                const dlBtn = document.createElement('button');
                dlBtn.className = 'btn-sm';
                dlBtn.textContent = 'Download HTML';
                dlBtn.style.marginRight = '0.5rem';
                dlBtn.onclick = () => {
                    window.location.href = `/api/download_gobuster_raw/${currentJobId}/${encodeURIComponent(res.ip)}`;
                };

                const pngBtn = document.createElement('button');
                pngBtn.className = 'btn-sm';
                pngBtn.textContent = 'Download PNG';
                pngBtn.onclick = () => {
                    if (window.ScanQueueUI) ScanQueueUI.downloadSinglePng('gobuster', res);
                };

                actionTd.appendChild(viewBtn);
                actionTd.appendChild(dlBtn);
                actionTd.appendChild(pngBtn);

                tr.appendChild(checkTd);
                tr.appendChild(targetTd);
                tr.appendChild(dirsTd);
                tr.appendChild(findingsTd);
                tr.appendChild(actionTd);
                resultsBody.appendChild(tr);
            }
        }
        if (window.ScanQueueUI) {
            ScanQueueUI.applyRequestIdFilter(data, scanCount, progressBar, resultsBody, pollOnce);
        }
    }

    function openModal(key) {
        const data = scanDataStore[key];
        if (!data) return;
        modalCommand.textContent = data.command;
        modalOutput.textContent = data.raw_output || "No output captured.";
        rawModal.classList.remove('hidden');
    }

    closeModal.onclick = () => rawModal.classList.add('hidden');
    window.onclick = (e) => {
        if (e.target === rawModal) rawModal.classList.add('hidden');
        if (e.target === tsModal) { tsModal.classList.add('hidden'); if (tsInterval) clearInterval(tsInterval); }
        if (e.target === liveModal) { liveModal.classList.add('hidden'); if (liveInterval) clearInterval(liveInterval); }
    };

    if (troubleshootBtn) {
        troubleshootBtn.onclick = () => {
            tsModal.classList.remove('hidden');
            pollDiagnostics();
            tsInterval = setInterval(pollDiagnostics, 2000);
        };
    }
    if (closeTsModal) {
        closeTsModal.onclick = () => { tsModal.classList.add('hidden'); if (tsInterval) clearInterval(tsInterval); };
    }
    if (tsRestartBtn) {
        tsRestartBtn.onclick = () => {
            sendAction('restart');
            tsModal.classList.add('hidden');
            if (tsInterval) clearInterval(tsInterval);
            scanStatusText.textContent = "Restarting current target...";
        };
    }
    function pollDiagnostics() {
        if (!currentJobId) return;
        fetch(`/api/troubleshoot/${currentJobId}`)
            .then(res => res.json())
            .then(data => {
                if (data.status === 'active') {
                    tsTarget.textContent = data.current_target;
                    tsElapsed.textContent = data.elapsed_seconds;
                    tsDiagnostic.textContent = data.likely_reason;
                } else {
                    tsTarget.textContent = data.message || data.status;
                }
            })
            .catch(err => console.error(err));
    }

    if (liveBtn) {
        liveBtn.onclick = () => {
            liveModal.classList.remove('hidden');
            pollLive();
            liveInterval = setInterval(pollLive, 1000);
        };
    }
    if (closeLiveModal) {
        closeLiveModal.onclick = () => { liveModal.classList.add('hidden'); if (liveInterval) clearInterval(liveInterval); };
    }
    function pollLive() {
        if (!currentJobId) return;
        fetch(`/api/live/${currentJobId}`)
            .then(res => res.json())
            .then(data => {
                if (window.ScanQueueUI) {
                    ScanQueueUI.updateLiveCliTabs(data, liveTabs, liveOutput);
                } else {
                    liveOutput.textContent = data.output;
                    liveOutput.scrollTop = liveOutput.scrollHeight;
                }
            })
            .catch(err => console.error(err));
    }

    function sendAction(action) {
        if (!currentJobId) return;
        fetch(`/api/action/${currentJobId}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: action })
        }).catch(err => console.error(err));
    }
    pauseBtn.onclick = () => { sendAction('pause'); pauseBtn.classList.add('hidden'); resumeBtn.classList.remove('hidden'); scanStatusText.textContent = "Pausing..."; };
    resumeBtn.onclick = () => { sendAction('resume'); resumeBtn.classList.add('hidden'); pauseBtn.classList.remove('hidden'); scanStatusText.textContent = "Resuming..."; };
    if (skipBtn) skipBtn.onclick = () => { sendAction('skip'); scanStatusText.textContent = "Skipping active target..."; };
    abortBtn.onclick = () => { if (confirm("Abort the remaining directory scans?")) { sendAction('abort'); scanStatusText.textContent = "Aborting..."; } };
});
