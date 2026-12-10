document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');
    const browseBtn = document.getElementById('browse-btn');
    const manualIpsInput = document.getElementById('manual-ips');
    const concurrencyInput = document.getElementById('concurrency-input');
    const startManualBtn = document.getElementById('start-manual-btn');
    const uploadError = document.getElementById('upload-error');
    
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
    const scanTypeSelect = document.getElementById('scan-type');
    const scanTypeDesc = document.getElementById('scan-type-desc');
    
    const descriptions = {
        'port': 'Port Scan: Quickly discovers all open TCP ports on the host.',
        'script': 'Script Scan: Runs Nmap version detection and default safe NSE scripts on discovered ports.',
        'full': 'Full Scan: Scans the entire 65,535 TCP port range and runs script scans on discovered ports.',
        'udp': 'UDP Scan: Scan for open UDP ports (requires sudo privileges).',
        'vulns': 'Vulns Scan: Checks discovered ports against CVE vulnerability databases and runs vuln scripts.',
        'recon': 'Recon Scan: Runs custom recommendation recon scripts based on discovered ports.',
        'all': 'All Scans: Runs every single scan module consecutively (Port, Script, Full, UDP, Vulns, Recon).',
        'network': 'Network Scan: Identifies active live hosts on the target subnet.'
    };

    if (scanTypeSelect) {
        scanTypeSelect.addEventListener('change', () => {
            const val = scanTypeSelect.value;
            scanTypeDesc.textContent = descriptions[val] || '';
        });
    }
    
    // Modal Elements
    const rawModal = document.getElementById('raw-modal');
    const closeModal = document.getElementById('close-modal');
    const modalCommand = document.getElementById('modal-command');
    const modalOutput = document.getElementById('modal-output');
    
    // Troubleshoot Elements
    const tsModal = document.getElementById('ts-modal');
    const closeTsModal = document.getElementById('close-ts-modal');
    const tsTarget = document.getElementById('ts-target');
    const tsElapsed = document.getElementById('ts-elapsed');
    const tsDiagnostic = document.getElementById('ts-diagnostic');
    const tsRestartBtn = document.getElementById('ts-restart-btn');
    let tsInterval = null;

    // Live CLI Elements
    const liveModal = document.getElementById('live-modal');
    const closeLiveModal = document.getElementById('close-live-modal');
    const liveTabs = document.getElementById('live-tabs');
    const liveOutput = document.getElementById('live-output');
    let liveInterval = null;

    let currentJobId = null;
    let pollInterval = null;
    let latestResults = [];
    
    // Store results to view raw outputs later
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
            if (currentJobId) ScanQueueUI.downloadBulkPngZip('automator', latestResults, getSelectedResultIds(), currentJobId, split);
        };
    }

    if (downloadBulkPngSepBtn) {
        downloadBulkPngSepBtn.onclick = () => {
            if (currentJobId) ScanQueueUI.downloadBulkPngSeparate('automator', latestResults, getSelectedResultIds());
        };
    }

    function attachJob(jobId) {
        currentJobId = jobId;
        localStorage.setItem('nmap_active_job_automator', jobId);
        uploadSection.classList.add('hidden');
        progressSection.classList.remove('hidden');
        scanActions.classList.remove('hidden');
        startPolling();
    }

    if (window.ScanQueueUI) {
        ScanQueueUI.loadRecoverableJobs('automator', attachJob);
    }

    // Upload Handlers
    browseBtn.addEventListener('click', () => fileInput.click());
    
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length) {
            handleFile(e.target.files[0]);
        }
    });

    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) {
            handleFile(e.dataTransfer.files[0]);
        }
    });

    function getConcurrency() {
        const val = parseInt(concurrencyInput ? concurrencyInput.value : '1', 10);
        if (isNaN(val) || val < 1) return 1;
        return Math.min(val, 50);
    }

    function submitAutomatorScan(formData) {
        uploadError.classList.add('hidden');
        uploadSection.classList.add('hidden');
        progressSection.classList.remove('hidden');
        scanActions.classList.remove('hidden');
        pauseBtn.classList.remove('hidden');
        resumeBtn.classList.add('hidden');

        fetch('/api/upload_automator', {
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
                localStorage.setItem('nmap_active_job_automator', currentJobId);
                startPolling();
            }
        })
        .catch(err => {
            showUploadSection();
            showError("Network error: Could not contact server.");
        });
    }

    if (startManualBtn) {
        startManualBtn.addEventListener('click', () => {
            const targetsText = manualIpsInput ? manualIpsInput.value.trim() : '';
            if (!targetsText) {
                showError("Please enter at least one IP address.");
                return;
            }
            const scanType = scanTypeSelect.value;
            const formData = new FormData();
            formData.append('targets_text', targetsText);
            formData.append('scan_type', scanType);
            formData.append('concurrency', getConcurrency());
            submitAutomatorScan(formData);
        });
    }

    function handleFile(file) {
        uploadError.classList.add('hidden');
        const lower = file.name.toLowerCase();
        if (!lower.endsWith('.csv') && !lower.endsWith('.xlsx')) {
            showError("Please upload a CSV or Excel (.xlsx) file.");
            return;
        }

        const scanType = scanTypeSelect.value;
        const formData = new FormData();
        formData.append('file', file);
        formData.append('scan_type', scanType);
        formData.append('concurrency', getConcurrency());
        submitAutomatorScan(formData);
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
        pollInterval = setInterval(pollOnce, 2000); // Poll every 2 seconds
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
                localStorage.removeItem('nmap_active_job_automator');
            }
            scanStatusText.textContent = status === 'completed' ? "Scan Completed!" : (status === 'interrupted' ? "Scan Interrupted." : "Scan Aborted.");
            scanActions.classList.add('hidden');
            downloadBtn.classList.remove('hidden');
            downloadBtn.onclick = () => {
                window.location.href = `/api/download_automator/${currentJobId}`;
            };
            if(skipBtn) skipBtn.classList.add('hidden');
            if(troubleshootBtn) troubleshootBtn.classList.add('hidden');
            if(liveBtn) liveBtn.classList.add('hidden');
        } else if (status === 'paused') {
            scanStatusText.textContent = "Scan Paused";
            pauseBtn.classList.add('hidden');
            resumeBtn.classList.remove('hidden');
            if(skipBtn) skipBtn.classList.add('hidden');
            if(troubleshootBtn) troubleshootBtn.classList.add('hidden');
            if(liveBtn) liveBtn.classList.add('hidden');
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
            if(skipBtn) skipBtn.classList.remove('hidden');
            if(troubleshootBtn) troubleshootBtn.classList.remove('hidden');
            if(liveBtn) liveBtn.classList.remove('hidden');
        }
        
        // Render new results
        const currentRowsCount = resultsBody.children.length;
        if (results.length > currentRowsCount) {
            for (let i = currentRowsCount; i < results.length; i++) {
                const res = results[i];
                const key = `${res.ip}`;
                scanDataStore[key] = res; // Save for modal
                
                const tr = document.createElement('tr');
                tr.dataset.requestId = res.request_id || '';

                const checkTd = document.createElement('td');
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.className = 'result-select';
                cb.dataset.id = res.id || '';
                checkTd.appendChild(cb);
                
                // Target IP
                const targetTd = document.createElement('td');
                const reqBadge = res.request_id ? `<div><span class="badge badge-info" style="font-size:0.72rem;">${res.request_id}</span></div>` : '';
                const linkedLine = res.linked_info ? `<div class="text-sm" style="color: var(--accent-blue);">${res.linked_info}</div>` : '';
                targetTd.innerHTML = `${reqBadge}<strong>${res.ip}</strong>${linkedLine}`;
                
                // Open Ports
                const portsTd = document.createElement('td');
                if (res.open_ports.includes('Error') || res.open_ports.includes('aborted') || res.open_ports.includes('down') || res.open_ports.includes('unresolvable')) {
                    portsTd.innerHTML = `<span class="badge badge-warning">${res.open_ports}</span>`;
                } else if (res.open_ports.includes('No open ports')) {
                    portsTd.innerHTML = `<span class="badge badge-info">No open ports</span>`;
                } else {
                    const pList = res.open_ports.split(',').map(p => `<span class="badge badge-info" style="background: rgba(88,166,255,0.1); border-color: var(--accent-blue);">${p.trim()}</span>`).join(' ');
                    portsTd.innerHTML = `<div style="display:flex; flex-wrap:wrap; gap:5px;">${pList}</div>`;
                }
                
                // Findings
                const findingsTd = document.createElement('td');
                if (res.findings === 'Clean') {
                    findingsTd.innerHTML = `<span class="badge badge-info">Clean</span>`;
                } else {
                    findingsTd.innerHTML = parseFindings(res.findings);
                }
                
                // Action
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
                    window.location.href = `/api/download_automator_raw/${currentJobId}/${res.ip}`;
                };

                const pngBtn = document.createElement('button');
                pngBtn.className = 'btn-sm';
                pngBtn.textContent = 'Download PNG';
                pngBtn.onclick = () => {
                    if (window.ScanQueueUI) ScanQueueUI.downloadSinglePng('automator', res);
                };
                
                actionTd.appendChild(viewBtn);
                actionTd.appendChild(dlBtn);
                actionTd.appendChild(pngBtn);
                
                tr.appendChild(checkTd);
                tr.appendChild(targetTd);
                tr.appendChild(portsTd);
                tr.appendChild(findingsTd);
                tr.appendChild(actionTd);
                
                resultsBody.appendChild(tr);
            }
        }
        if (window.ScanQueueUI) {
            ScanQueueUI.applyRequestIdFilter(data, scanCount, progressBar, resultsBody, pollOnce);
        }
    }

    function parseFindings(findingsStr) {
        if (!findingsStr) return '';
        const items = findingsStr.split(', ');
        return items.map(item => {
            let className = 'badge-info';
            if (item.includes('CRITICAL') || item.includes('Expired') || item.includes('VULNERABLE') || item.includes('CVE')) className = 'badge-critical';
            else if (item.includes('WARNING') || item.includes('Weak') || item.includes('untrusted') || item.includes('Self-signed') || item.includes('skipped')) className = 'badge-warning';
            
            // Clean up the text by removing tags
            let cleanItem = item.replace(/CRITICAL: |WARNING: |INFO: /, '');
            return `<div style="margin-bottom: 0.5rem;"><span class="badge ${className}" style="display:inline-block; text-align: left; white-space: normal; line-height: 1.4;">{cleanItem}</span></div>`
                .replace('{cleanItem}', cleanItem);
        }).join('');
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
        if (e.target === tsModal) {
            tsModal.classList.add('hidden');
            if (tsInterval) clearInterval(tsInterval);
        }
        if (e.target === liveModal) {
            liveModal.classList.add('hidden');
            if (liveInterval) clearInterval(liveInterval);
        }
    }
        
    if (troubleshootBtn) {
        troubleshootBtn.onclick = () => {
            tsModal.classList.remove('hidden');
            pollTroubleshoot();
            tsInterval = setInterval(pollTroubleshoot, 1000);
        };
    }

    if (closeTsModal) {
        closeTsModal.onclick = () => {
            tsModal.classList.add('hidden');
            if (tsInterval) clearInterval(tsInterval);
        };
    }

    if (tsRestartBtn) {
        tsRestartBtn.onclick = () => {
            sendAction('restart');
            tsTarget.textContent = "Restarting...";
        };
    }

    function pollTroubleshoot() {
        if (!currentJobId) return;
        fetch(`/api/troubleshoot/${currentJobId}`)
            .then(res => res.json())
            .then(data => {
                if (data.status === 'active') {
                    tsTarget.textContent = data.current_target;
                    tsElapsed.textContent = data.elapsed_seconds;
                    
                    tsDiagnostic.textContent = data.likely_reason;
                    tsDiagnostic.className = 'badge';
                    
                    if (data.likely_reason.includes('CRITICAL')) {
                        tsDiagnostic.classList.add('badge-critical');
                    } else if (data.likely_reason.includes('WARNING')) {
                        tsDiagnostic.classList.add('badge-warning');
                    } else {
                        tsDiagnostic.classList.add('badge-info');
                        tsDiagnostic.style.background = 'rgba(88,166,255,0.1)';
                        tsDiagnostic.style.borderColor = 'var(--accent-blue)';
                    }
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
        closeLiveModal.onclick = () => {
            liveModal.classList.add('hidden');
            if (liveInterval) clearInterval(liveInterval);
        };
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

    // Action Logic
    function sendAction(action) {
        if (!currentJobId) return;
        fetch(`/api/action/${currentJobId}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: action })
        }).catch(err => console.error(err));
    }

    pauseBtn.onclick = () => {
        sendAction('pause');
        pauseBtn.classList.add('hidden');
        resumeBtn.classList.remove('hidden');
        scanStatusText.textContent = "Pausing...";
    };

    resumeBtn.onclick = () => {
        sendAction('resume');
        resumeBtn.classList.add('hidden');
        pauseBtn.classList.remove('hidden');
        scanStatusText.textContent = "Resuming...";
    };

    if (skipBtn) {
        skipBtn.onclick = () => {
            sendAction('skip');
        };
    }

    abortBtn.onclick = () => {
        if (confirm("Are you sure you want to abort the scan?")) {
            sendAction('abort');
            scanActions.classList.add('hidden');
            scanStatusText.textContent = "Aborting...";
        }
    };
});
