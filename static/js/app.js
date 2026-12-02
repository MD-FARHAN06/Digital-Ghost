(() => {
    'use strict';

    const STORAGE_HISTORY_KEY = 'digital_ghost_scan_history_v1';
    const STORAGE_PREFS_KEY = 'digital_ghost_workstation_prefs_v1';

    const SUPPORTED_EXTENSIONS = ['pdf', 'png', 'jpg', 'jpeg', 'bmp', 'webp', 'tiff'];
    const IMAGE_EXTENSIONS = ['png', 'jpg', 'jpeg', 'bmp', 'webp', 'tiff'];

    const VIEW_METADATA = {
        overview: {
            title: 'Overview',
            subtitle: 'Session forensic telemetry and risk summary'
        },
        scanner: {
            title: 'File Scanner',
            subtitle: 'Submit PDF or image artifacts for forensic inspection'
        },
        history: {
            title: 'Analysis History',
            subtitle: 'Recorded scan sessions from backend responses'
        },
        reports: {
            title: 'Security Reports',
            subtitle: 'Structured forensic assessment and JSON export'
        },
        settings: {
            title: 'Settings',
            subtitle: 'Workstation preferences and backend API diagnostics'
        },
        developer: {
            title: 'Developer Info',
            subtitle: 'Platform architecture, scoring methodology, and credits'
        }
    };

    const TEXT_POSITIVE_MESSAGES = new Set([
        'URL detected in extracted text.',
        'Email address detected in extracted text.',
        'Possible Base64-encoded text detected.',
        'Encryption-related keywords detected.'
    ]);

    const FILE_STRUCTURE_MESSAGES = new Set([
        'JPEG end marker was not found.',
        'Data exists after the JPEG end marker.',
        'No trailing data found after JPEG end marker.',
        'Data exists after the PNG IEND chunk.',
        'No trailing data found after PNG IEND.',
        'PNG IEND chunk was not found.',
        'Unknown image file structure.',
        'File structure analysis failed.',
        'JPEG structural markers analyzed.'
    ]);

    const ANALYSIS_MODULES = [
        {
            id: 'pdf_structure',
            title: '1. PDF Structure Analysis',
            subtitle: 'Header, objects, streams, JS, actions, embedded files',
            appliesTo: (ext) => ext === '.pdf',
            naLabel: 'PDF Only',
            matcher: (f) => f.source === 'PDF Structure Analysis'
        },
        {
            id: 'pdf_revision',
            title: '2. PDF Revision Analysis',
            subtitle: 'Multiple %%EOF markers, incremental updates, trailing bytes',
            appliesTo: (ext) => ext === '.pdf',
            naLabel: 'PDF Only',
            matcher: (f) =>
                f.source === 'PDF Revision Analysis' ||
                f.source === 'PDF Revision Object Analysis'
        },
        {
            id: 'xref_analysis',
            title: '3. XRef Analysis',
            subtitle: 'startxref offsets, revision chain mapping, loop validation',
            appliesTo: (ext) => ext === '.pdf',
            naLabel: 'PDF Only',
            matcher: (f) =>
                f.source === 'PDF Structure' ||
                (f.source || '').includes('XRef') ||
                (f.message || '').includes('XRef')
        },
        {
            id: 'metadata_analysis',
            title: '4. Metadata Analysis',
            subtitle: 'Document metadata terms, Producer/Creator, timestamps',
            appliesTo: (ext) => ext === '.pdf',
            naLabel: 'PDF Only',
            matcher: (f) =>
                f.source === 'PDF Metadata Analysis' ||
                f.category === 'Metadata'
        },
        {
            id: 'encryption_analysis',
            title: '5. Encryption Analysis',
            subtitle: 'PDF encryption and password protection status',
            appliesTo: (ext) => ext === '.pdf',
            naLabel: 'PDF Only',
            matcher: (f) =>
                f.source === 'PDF Encryption Analysis' ||
                f.category === 'Encryption'
        },
        {
            id: 'text_analysis',
            title: '6. Text Analysis',
            subtitle: 'Extracted text inspection for URLs, emails, Base64, keywords',
            appliesTo: () => true,
            naLabel: 'Universal',
            matcher: (f) =>
                f.category === 'Text Analysis' ||
                f.source === 'Text Analysis' ||
                TEXT_POSITIVE_MESSAGES.has(f.message)
        },
        {
            id: 'image_metadata',
            title: '7. Image Metadata Analysis',
            subtitle: 'Image format, dimensions, mode, and EXIF metadata check',
            appliesTo: (ext) => IMAGE_EXTENSIONS.includes(ext.replace('.', '')),
            naLabel: 'Image Only',
            matcher: (f) =>
                f.category === 'Image Analysis' ||
                (f.source || '').includes('Image Metadata') ||
                (f.message || '').includes('EXIF metadata')
        },
        {
            id: 'ocr_analysis',
            title: '8. OCR Analysis',
            subtitle: 'Tesseract OCR extraction status on image payloads',
            appliesTo: (ext) => IMAGE_EXTENSIONS.includes(ext.replace('.', '')),
            naLabel: 'Image Only',
            matcher: (f) =>
                f.category === 'OCR' ||
                (f.source || '').includes('OCR') ||
                (f.message || '').includes('OCR')
        },
        {
            id: 'file_structure',
            title: '9. File Structure Analysis',
            subtitle: 'JPEG EOI / marker integrity and PNG IEND boundary check',
            appliesTo: (ext) => IMAGE_EXTENSIONS.includes(ext.replace('.', '')),
            naLabel: 'Image Only',
            matcher: (f) => FILE_STRUCTURE_MESSAGES.has(f.message)
        },
        {
            id: 'steganography',
            title: '10. Steganography Analysis',
            subtitle: 'Statistical pixel uniqueness, LSB distribution, channel averages',
            appliesTo: (ext) => IMAGE_EXTENSIONS.includes(ext.replace('.', '')),
            naLabel: 'Image Only',
            matcher: (f) =>
                f.category === 'Steganography' ||
                (f.source || '').includes('Steganography') ||
                (f.message || '').toLowerCase().includes('steganography')
        }
    ];

    const state = {
        activeView: 'overview',
        selectedFile: null,
        selectedFileSha256: null,
        isScanning: false,
        scanHistory: [],
        activeScanId: null,
        activeReportId: null,
        findingsSeverityFilter: 'ALL',
        findingsCategoryFilter: 'ALL',
        findingsSearchQuery: '',
        historySearchQuery: '',
        historyRiskFilter: 'ALL',
        prefs: {
            persistHistory: true,
            autoExpandElevated: true,
            defaultView: 'overview'
        }
    };

    const dom = {};

    document.addEventListener('DOMContentLoaded', init);

    function init() {
        cacheDom();
        loadPreferences();
        loadHistory();
        bindEvents();
        applyPreferencesToUI();
        refreshAllViews();

        const initialView = resolveInitialView();
        navigateTo(initialView, { updateHash: false });
        checkSystemConnection();
    }

    function cacheDom() {
        const ids = [
            'sidebar', 'sidebarBackdrop', 'sidebarCloseBtn', 'mobileMenuBtn',
            'headerPageTitle', 'headerPageSubtitle', 'scannerStatusDot', 'scannerStatusText',
            'systemStatusDot', 'systemStatusText', 'navHistoryCount',
            'kpiTotalScanned', 'kpiTotalFindingsSub', 'kpiHighRisk', 'kpiMediumRisk', 'kpiLowRisk',
            'overviewFindingsTotalBadge', 'overviewSeverityBody', 'overviewCategoriesCountBadge',
            'overviewCategoryBody', 'overviewRecentContainer',
            'dropzone', 'fileInput', 'dropzoneIdle', 'browseFilesBtn', 'fileSelectedCard',
            'selectedFileTypeBadge', 'selectedFilename', 'selectedFilesize', 'selectedFileExt',
            'selectedHashSep', 'selectedFileHash', 'removeFileBtn', 'scannerValidationAlert',
            'scannerValidationMessage', 'scannerReadyHint', 'clearScannerBtn', 'scanBtn',
            'scanLoadingPanel', 'loadingTitle', 'loadingSubtitle', 'loadingElapsed',
            'stageUpload', 'stageAnalyze', 'stageParse',
            'scanCompletionBanner', 'scanCompletionText', 'openCurrentReportBtn', 'exportScannerJsonBtn',
            'scannerResultsContainer', 'riskGaugeArc', 'resRiskScore', 'resRiskLevel',
            'resFileName', 'resScanDuration', 'resAssessmentHeading', 'resRiskDescription',
            'resFileSize', 'resFileExt', 'resTotalFindings', 'resTimestamp',
            'severityFilterGrid', 'resCountTotal', 'resCountCritical', 'resCountHigh',
            'resCountWarning', 'resCountNotice', 'resCountInfo',
            'expandAllEvidenceBtn', 'collapseAllEvidenceBtn', 'findingsSearchInput',
            'findingsCategoryPills', 'findingsListContainer', 'modulesActiveSummary', 'analysisModulesGrid',
            'clearHistoryBtn', 'historySearchInput', 'historyRiskFilter', 'clearHistoryConfirmBar',
            'confirmClearHistoryBtn', 'cancelClearHistoryBtn', 'historyTableContainer',
            'reportSelect', 'reportCopyJsonBtn', 'reportDownloadJsonBtn', 'reportPrintBtn',
            'reportDocumentContainer',
            'prefPersistHistory', 'prefAutoExpandElevated', 'prefDefaultView', 'settingsResetBtn',
            'testConnectionBtn', 'diagConnectionState', 'toastContainer'
        ];
        ids.forEach((id) => {
            dom[id] = document.getElementById(id);
        });
    }

    function bindEvents() {
        // Navigation items & data-nav-target triggers
        document.addEventListener('click', (e) => {
            const navBtn = e.target.closest('.nav-item[data-view]');
            if (navBtn) {
                navigateTo(navBtn.dataset.view);
                closeMobileSidebar();
                return;
            }

            const targetBtn = e.target.closest('[data-nav-target]');
            if (targetBtn) {
                e.preventDefault();
                navigateTo(targetBtn.dataset.navTarget);
                closeMobileSidebar();
            }
        });

        window.addEventListener('hashchange', () => {
            const hashView = window.location.hash.replace('#', '').trim();
            if (VIEW_METADATA[hashView] && hashView !== state.activeView) {
                navigateTo(hashView, { updateHash: false });
            }
        });

        // Mobile sidebar controls
        dom.mobileMenuBtn.addEventListener('click', openMobileSidebar);
        dom.sidebarCloseBtn.addEventListener('click', closeMobileSidebar);
        dom.sidebarBackdrop.addEventListener('click', closeMobileSidebar);
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                closeMobileSidebar();
            }
        });

        // Dropzone & file selection
        dom.browseFilesBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            if (!state.isScanning) {
                dom.fileInput.click();
            }
        });

        dom.dropzone.addEventListener('click', (e) => {
            if (state.isScanning) return;
            if (e.target.closest('#fileSelectedCard') || e.target.closest('#removeFileBtn')) return;
            dom.fileInput.click();
        });

        dom.dropzone.addEventListener('keydown', (e) => {
            if (state.isScanning) return;
            if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('button')) {
                e.preventDefault();
                dom.fileInput.click();
            }
        });

        ['dragenter', 'dragover'].forEach((evt) => {
            dom.dropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                e.stopPropagation();
                if (!state.isScanning) {
                    dom.dropzone.classList.add('dragover');
                }
            });
        });

        ['dragleave', 'drop'].forEach((evt) => {
            dom.dropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                e.stopPropagation();
                dom.dropzone.classList.remove('dragover');
            });
        });

        dom.dropzone.addEventListener('drop', (e) => {
            if (state.isScanning) return;
            const files = e.dataTransfer && e.dataTransfer.files;
            if (files && files.length > 0) {
                handleCandidateFile(files[0]);
            }
        });

        dom.fileInput.addEventListener('change', () => {
            if (dom.fileInput.files && dom.fileInput.files.length > 0) {
                handleCandidateFile(dom.fileInput.files[0]);
            }
        });

        dom.removeFileBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            clearFileSelection();
        });

        dom.clearScannerBtn.addEventListener('click', () => {
            clearFileSelection();
            hideValidationAlert();
        });

        dom.scanBtn.addEventListener('click', executeSecurityScan);

        // Completion actions
        dom.openCurrentReportBtn.addEventListener('click', () => {
            if (state.activeScanId) {
                state.activeReportId = state.activeScanId;
                renderReportsView();
                navigateTo('reports');
            }
        });

        dom.exportScannerJsonBtn.addEventListener('click', () => {
            const record = getScanById(state.activeScanId);
            if (record) {
                downloadJsonReport(record);
            }
        });

        // Severity filter cards
        dom.severityFilterGrid.addEventListener('click', (e) => {
            const card = e.target.closest('.sev-card[data-severity-filter]');
            if (!card) return;
            const clicked = card.dataset.severityFilter;
            if (clicked === state.findingsSeverityFilter && clicked !== 'ALL') {
                state.findingsSeverityFilter = 'ALL';
            } else {
                state.findingsSeverityFilter = clicked;
            }
            updateSeverityFilterButtons();
            const record = getScanById(state.activeScanId);
            if (record) renderFindingsList(record);
        });

        // Category pills
        dom.findingsCategoryPills.addEventListener('click', (e) => {
            const pill = e.target.closest('.filter-pill[data-cat-filter]');
            if (!pill) return;
            state.findingsCategoryFilter = pill.dataset.catFilter;
            updateCategoryFilterPills();
            const record = getScanById(state.activeScanId);
            if (record) renderFindingsList(record);
        });

        // Search findings
        dom.findingsSearchInput.addEventListener('input', () => {
            state.findingsSearchQuery = dom.findingsSearchInput.value.trim().toLowerCase();
            const record = getScanById(state.activeScanId);
            if (record) renderFindingsList(record);
        });

        dom.expandAllEvidenceBtn.addEventListener('click', () => {
            dom.findingsListContainer.querySelectorAll('.finding-card').forEach((card) => {
                card.classList.add('open');
                const btn = card.querySelector('.finding-card-trigger');
                if (btn) btn.setAttribute('aria-expanded', 'true');
            });
        });

        dom.collapseAllEvidenceBtn.addEventListener('click', () => {
            dom.findingsListContainer.querySelectorAll('.finding-card').forEach((card) => {
                card.classList.remove('open');
                const btn = card.querySelector('.finding-card-trigger');
                if (btn) btn.setAttribute('aria-expanded', 'false');
            });
        });

        // History filters & clear
        dom.historySearchInput.addEventListener('input', () => {
            state.historySearchQuery = dom.historySearchInput.value.trim().toLowerCase();
            renderHistoryView();
        });

        dom.historyRiskFilter.addEventListener('change', () => {
            state.historyRiskFilter = dom.historyRiskFilter.value;
            renderHistoryView();
        });

        dom.clearHistoryBtn.addEventListener('click', () => {
            if (state.scanHistory.length === 0) {
                showToast('Analysis history is already empty.');
                return;
            }
            dom.clearHistoryConfirmBar.classList.remove('hidden');
        });

        dom.cancelClearHistoryBtn.addEventListener('click', () => {
            dom.clearHistoryConfirmBar.classList.add('hidden');
        });

        dom.confirmClearHistoryBtn.addEventListener('click', () => {
            clearAllHistory();
            dom.clearHistoryConfirmBar.classList.add('hidden');
            showToast('Local analysis history cleared.', 'success');
        });

        // Reports actions
        dom.reportSelect.addEventListener('change', () => {
            state.activeReportId = dom.reportSelect.value || null;
            renderReportsView();
        });

        dom.reportCopyJsonBtn.addEventListener('click', async () => {
            const record = getScanById(state.activeReportId);
            if (!record) return;
            try {
                await navigator.clipboard.writeText(JSON.stringify(record.raw, null, 2));
                showToast('JSON report copied to clipboard.', 'success');
            } catch (err) {
                showToast('Clipboard write unavailable in this browser context.', 'error');
            }
        });

        dom.reportDownloadJsonBtn.addEventListener('click', () => {
            const record = getScanById(state.activeReportId);
            if (record) downloadJsonReport(record);
        });

        dom.reportPrintBtn.addEventListener('click', () => {
            window.print();
        });

        // Settings
        dom.prefPersistHistory.addEventListener('change', () => {
            state.prefs.persistHistory = dom.prefPersistHistory.checked;
            savePreferences();
            if (state.prefs.persistHistory) {
                saveHistory();
                showToast('Local history persistence enabled.', 'success');
            } else {
                try {
                    localStorage.removeItem(STORAGE_HISTORY_KEY);
                } catch (_) {}
                showToast('Local storage persistence disabled for future reloads.');
            }
        });

        dom.prefAutoExpandElevated.addEventListener('change', () => {
            state.prefs.autoExpandElevated = dom.prefAutoExpandElevated.checked;
            savePreferences();
            const record = getScanById(state.activeScanId);
            if (record) renderFindingsList(record);
            showToast('Evidence display preference updated.');
        });

        dom.prefDefaultView.addEventListener('change', () => {
            state.prefs.defaultView = dom.prefDefaultView.value;
            savePreferences();
            showToast('Default startup view updated.');
        });

        dom.settingsResetBtn.addEventListener('click', () => {
            clearAllHistory();
            state.prefs = {
                persistHistory: true,
                autoExpandElevated: true,
                defaultView: 'overview'
            };
            try {
                localStorage.removeItem(STORAGE_PREFS_KEY);
                localStorage.removeItem(STORAGE_HISTORY_KEY);
            } catch (_) {}
            applyPreferencesToUI();
            showToast('Workstation cache and preferences reset.', 'success');
        });

        dom.testConnectionBtn.addEventListener('click', checkSystemConnection);
    }

    /* ================= NAVIGATION ================= */
    function resolveInitialView() {
        const hash = window.location.hash.replace('#', '').trim();
        if (VIEW_METADATA[hash]) return hash;
        return VIEW_METADATA[state.prefs.defaultView] ? state.prefs.defaultView : 'overview';
    }

    function navigateTo(viewId, options = { updateHash: true }) {
        if (!VIEW_METADATA[viewId]) return;
        state.activeView = viewId;

        document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
            btn.classList.toggle('active', btn.dataset.view === viewId);
        });

        document.querySelectorAll('.view-section').forEach((sec) => {
            sec.classList.toggle('active', sec.id === `view-${viewId}`);
        });

        dom.headerPageTitle.textContent = VIEW_METADATA[viewId].title;
        dom.headerPageSubtitle.textContent = VIEW_METADATA[viewId].subtitle;

        if (options.updateHash) {
            history.replaceState(null, '', `#${viewId}`);
        }
    }

    function openMobileSidebar() {
        dom.sidebar.classList.add('open');
        dom.sidebarBackdrop.classList.add('visible');
        dom.mobileMenuBtn.setAttribute('aria-expanded', 'true');
    }

    function closeMobileSidebar() {
        dom.sidebar.classList.remove('open');
        dom.sidebarBackdrop.classList.remove('visible');
        dom.mobileMenuBtn.setAttribute('aria-expanded', 'false');
    }

    /* ================= SERVER CONNECTIVITY ================= */
    async function checkSystemConnection() {
        try {
            const resp = await fetch('/', { method: 'GET', cache: 'no-store' });
            if (resp.ok) {
                dom.systemStatusDot.className = 'status-dot dot-online';
                dom.systemStatusText.textContent = 'Connected';
                if (!state.isScanning) {
                    dom.scannerStatusDot.className = 'status-dot dot-ready';
                    dom.scannerStatusText.textContent = 'Ready';
                }
                dom.diagConnectionState.textContent = `Connected (GET / HTTP ${resp.status})`;
                return true;
            }
            throw new Error(`HTTP ${resp.status}`);
        } catch (err) {
            dom.systemStatusDot.className = 'status-dot dot-offline';
            dom.systemStatusText.textContent = 'Unreachable';
            dom.scannerStatusDot.className = 'status-dot dot-offline';
            dom.scannerStatusText.textContent = 'Offline';
            dom.diagConnectionState.textContent = 'Unreachable (Cannot reach server.py)';
            return false;
        }
    }

    /* ================= FILE VALIDATION & SCANNER ================= */
    async function handleCandidateFile(file) {
        hideValidationAlert();

        const ext = getExtension(file.name);
        if (!ext || !SUPPORTED_EXTENSIONS.includes(ext)) {
            clearFileSelection();
            const label = ext ? `.${ext}` : 'unknown';
            const msg = `Unsupported file type (${label}). Allowed formats: PDF, PNG, JPG, JPEG, BMP, WEBP, TIFF.`;
            showValidationAlert(msg);
            showToast(msg, 'error');
            return;
        }

        if (file.size === 0) {
            clearFileSelection();
            const msg = 'The selected file is empty (0 bytes). Please provide a valid artifact.';
            showValidationAlert(msg);
            showToast(msg, 'error');
            return;
        }

        state.selectedFile = file;
        state.selectedFileSha256 = null;

        dom.selectedFileTypeBadge.textContent = ext.toUpperCase();
        dom.selectedFilename.textContent = file.name;
        dom.selectedFilesize.textContent = `${formatBytes(file.size)} (${file.size.toLocaleString()} bytes)`;
        dom.selectedFileExt.textContent = `.${ext}`;
        dom.selectedHashSep.classList.add('hidden');
        dom.selectedFileHash.classList.add('hidden');
        dom.selectedFileHash.textContent = '';

        dom.dropzoneIdle.classList.add('hidden');
        dom.fileSelectedCard.classList.remove('hidden');
        dom.scanBtn.disabled = false;
        dom.clearScannerBtn.disabled = false;
        dom.scannerReadyHint.textContent = `Ready to submit "${file.name}" to POST /api/scan.`;

        // Compute real SHA-256 fingerprint client-side if Web Crypto is available
        if (window.crypto && window.crypto.subtle) {
            try {
                const buffer = await file.arrayBuffer();
                if (state.selectedFile !== file) return;
                const digest = await window.crypto.subtle.digest('SHA-256', buffer);
                if (state.selectedFile !== file) return;
                const hex = Array.from(new Uint8Array(digest))
                    .map((b) => b.toString(16).padStart(2, '0'))
                    .join('');
                state.selectedFileSha256 = hex;
                dom.selectedFileHash.textContent = `SHA-256: ${hex.slice(0, 16)}...`;
                dom.selectedFileHash.title = `SHA-256: ${hex}`;
                dom.selectedHashSep.classList.remove('hidden');
                dom.selectedFileHash.classList.remove('hidden');
            } catch (_) {
                // Gracefully omit SHA-256 if browser context blocks SubtleCrypto
            }
        }
    }

    function clearFileSelection() {
        state.selectedFile = null;
        state.selectedFileSha256 = null;
        dom.fileInput.value = '';
        dom.dropzoneIdle.classList.remove('hidden');
        dom.fileSelectedCard.classList.add('hidden');
        dom.scanBtn.disabled = true;
        dom.clearScannerBtn.disabled = true;
        dom.scannerReadyHint.textContent = 'Select a valid PDF or image file to run analysis via /api/scan.';
    }

    function showValidationAlert(msg) {
        dom.scannerValidationMessage.textContent = msg;
        dom.scannerValidationAlert.classList.remove('hidden');
    }

    function hideValidationAlert() {
        dom.scannerValidationAlert.classList.add('hidden');
        dom.scannerValidationMessage.textContent = '';
    }

    async function executeSecurityScan() {
        if (!state.selectedFile || state.isScanning) return;

        const targetFile = state.selectedFile;
        const targetSha = state.selectedFileSha256;

        hideValidationAlert();
        state.isScanning = true;
        dom.scanBtn.disabled = true;
        dom.clearScannerBtn.disabled = true;
        dom.removeFileBtn.disabled = true;
        dom.scanCompletionBanner.classList.add('hidden');
        dom.scannerResultsContainer.classList.add('hidden');

        // Set honest engine loading state
        dom.scannerStatusDot.className = 'status-dot dot-scanning';
        dom.scannerStatusText.textContent = 'Scanning';
        dom.loadingTitle.textContent = `Analyzing ${targetFile.name}`;
        dom.loadingSubtitle.textContent = 'Uploading artifact and executing backend forensic modules...';
        dom.stageUpload.className = 'stage-chip active';
        dom.stageAnalyze.className = 'stage-chip';
        dom.stageParse.className = 'stage-chip';
        dom.scanLoadingPanel.classList.remove('hidden');

        const startTime = performance.now();
        dom.loadingElapsed.textContent = '0.0s';
        const timerInterval = window.setInterval(() => {
            const elapsed = (performance.now() - startTime) / 1000;
            dom.loadingElapsed.textContent = `${elapsed.toFixed(1)}s`;
        }, 100);

        const formData = new FormData();
        formData.append('file', targetFile);

        try {
            dom.stageUpload.className = 'stage-chip done';
            dom.stageAnalyze.className = 'stage-chip active';

            const response = await fetch('/api/scan', {
                method: 'POST',
                body: formData
            });

            dom.stageAnalyze.className = 'stage-chip done';
            dom.stageParse.className = 'stage-chip active';

            let data;
            try {
                data = await response.json();
            } catch (parseErr) {
                throw new Error('Backend returned a non-JSON response.');
            }

            if (!response.ok || data.error) {
                throw new Error(data.error || `Server error (HTTP ${response.status})`);
            }

            const durationMs = Math.round(performance.now() - startTime);
            dom.stageParse.className = 'stage-chip done';

            const record = {
                id: `DG-${Date.now()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
                timestampIso: new Date().toISOString(),
                durationMs,
                sha256: targetSha,
                raw: data
            };

            addScanRecord(record);
            state.activeScanId = record.id;
            state.activeReportId = record.id;
            state.findingsSeverityFilter = 'ALL';
            state.findingsCategoryFilter = 'ALL';
            state.findingsSearchQuery = '';
            dom.findingsSearchInput.value = '';

            renderScannerResults(record);
            refreshAllViews();

            dom.scanLoadingPanel.classList.add('hidden');
            dom.scanCompletionText.textContent =
                `Completed analysis of "${data.file_name}" in ${(durationMs / 1000).toFixed(2)}s — Risk Level: ${data.risk_level} (${data.risk_score} pts).`;
            dom.scanCompletionBanner.classList.remove('hidden');
            dom.scannerResultsContainer.classList.remove('hidden');

            dom.systemStatusDot.className = 'status-dot dot-online';
            dom.systemStatusText.textContent = 'Connected';
            showToast(`Scan complete: ${data.file_name} (${data.risk_level})`, 'success');

        } catch (err) {
            dom.scanLoadingPanel.classList.add('hidden');
            const errMsg = err && err.message ? err.message : 'Unable to connect to backend server.';
            showValidationAlert(`Scan failed: ${errMsg}`);
            showToast(`Scan failed: ${errMsg}`, 'error');
            checkSystemConnection();
        } finally {
            window.clearInterval(timerInterval);
            state.isScanning = false;
            dom.scanBtn.disabled = !state.selectedFile;
            dom.clearScannerBtn.disabled = !state.selectedFile;
            dom.removeFileBtn.disabled = false;
            dom.scannerStatusDot.className = 'status-dot dot-ready';
            dom.scannerStatusText.textContent = 'Ready';
        }
    }

    /* ================= RENDER SCANNER RESULTS ================= */
    function renderScannerResults(record) {
        const data = record.raw;
        const breakdown = data.breakdown || {};
        const total = Number(breakdown.total || 0);
        const riskScore = Number(data.risk_score || 0);
        const riskLevel = String(data.risk_level || 'UNKNOWN').toUpperCase();

        // Gauge arc calculation (circumference 2 * pi * 50 = 314.16)
        const circumference = 314.16;
        const clampedRatio = Math.min(Math.max(riskScore / 12, riskScore > 0 ? 0.08 : 0), 1);
        const offset = circumference * (1 - clampedRatio);
        dom.riskGaugeArc.setAttribute('stroke-dashoffset', offset.toFixed(2));
        dom.riskGaugeArc.setAttribute('class', `gauge-arc ${riskLevel}`);

        dom.resRiskScore.textContent = String(riskScore);
        dom.resRiskLevel.textContent = riskLevel;
        dom.resRiskLevel.className = `risk-level-badge ${riskLevel}`;
        dom.resFileName.textContent = data.file_name || 'Unknown';
        dom.resScanDuration.textContent = record.durationMs ? `${(record.durationMs / 1000).toFixed(2)}s` : 'Saved';

        if (riskLevel === 'HIGH' || riskLevel === 'CRITICAL') {
            dom.resAssessmentHeading.textContent = 'High-Risk Security Indicators Detected';
        } else if (riskLevel === 'MEDIUM') {
            dom.resAssessmentHeading.textContent = 'Moderate Security Indicators Detected';
        } else {
            dom.resAssessmentHeading.textContent = 'Low-Risk Assessment';
        }

        dom.resRiskDescription.textContent = data.risk_description || '';
        dom.resFileSize.textContent = `${formatBytes(Number(data.file_size || 0))} (${Number(data.file_size || 0).toLocaleString()} B)`;
        dom.resFileExt.textContent = data.file_extension || '—';
        dom.resTotalFindings.textContent = String(total);
        dom.resTimestamp.textContent = formatTimestamp(record.timestampIso);

        // Severity Breakdown counters
        dom.resCountTotal.textContent = String(total);
        dom.resCountCritical.textContent = String(breakdown.critical || 0);
        dom.resCountHigh.textContent = String(breakdown.high || 0);
        dom.resCountWarning.textContent = String(breakdown.warning || 0);
        dom.resCountNotice.textContent = String(breakdown.notice || 0);
        dom.resCountInfo.textContent = String(breakdown.info || 0);

        updateSeverityFilterButtons();
        renderCategoryPills(record);
        renderFindingsList(record);
        renderAnalysisModules(record);
    }

    function updateSeverityFilterButtons() {
        dom.severityFilterGrid.querySelectorAll('.sev-card').forEach((card) => {
            card.classList.toggle('active', card.dataset.severityFilter === state.findingsSeverityFilter);
        });
    }

    function renderCategoryPills(record) {
        const categories = record.raw.categories || {};
        const total = (record.raw.findings || []).length;
        const categoryNames = Object.keys(categories);

        let html = `<button type="button" class="filter-pill ${state.findingsCategoryFilter === 'ALL' ? 'active' : ''}" data-cat-filter="ALL">All Categories (${total})</button>`;
        categoryNames.forEach((catName) => {
            const count = Array.isArray(categories[catName]) ? categories[catName].length : 0;
            const activeClass = state.findingsCategoryFilter === catName ? 'active' : '';
            html += `<button type="button" class="filter-pill ${activeClass}" data-cat-filter="${escapeHtml(catName)}">${escapeHtml(catName)} (${count})</button>`;
        });

        dom.findingsCategoryPills.innerHTML = html;
    }

    function updateCategoryFilterPills() {
        dom.findingsCategoryPills.querySelectorAll('.filter-pill').forEach((pill) => {
            pill.classList.toggle('active', pill.dataset.catFilter === state.findingsCategoryFilter);
        });
    }

    function renderFindingsList(record) {
        const findings = Array.isArray(record.raw.findings) ? record.raw.findings : [];
        const sevFilter = state.findingsSeverityFilter;
        const catFilter = state.findingsCategoryFilter;
        const query = state.findingsSearchQuery;

        const filtered = findings.filter((item) => {
            if (sevFilter !== 'ALL' && item.severity !== sevFilter) return false;
            if (catFilter !== 'ALL' && (item.category || 'General') !== catFilter) return false;
            if (query) {
                const haystack = [
                    item.message,
                    item.severity,
                    item.category,
                    item.source,
                    item.confidence,
                    item.evidence
                ].join(' ').toLowerCase();
                if (!haystack.includes(query)) return false;
            }
            return true;
        });

        if (filtered.length === 0) {
            dom.findingsListContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-icon">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
                            <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
                        </svg>
                    </div>
                    <div class="empty-title">No findings match the current filter</div>
                    <div class="empty-desc">Adjust the severity filter, category tab, or search term to inspect all ${findings.length} backend findings.</div>
                </div>
            `;
            return;
        }

        const fragment = document.createDocumentFragment();
        filtered.forEach((item) => {
            const sev = escapeHtml(item.severity || 'INFO');
            const msg = escapeHtml(item.message || 'Unnamed finding');
            const category = escapeHtml(item.category || 'General');
            const source = escapeHtml(item.source || 'Unknown');
            const confidence = escapeHtml(item.confidence || 'LOW');
            const points = Number(item.points || 0);
            const evidence = escapeHtml(item.evidence || item.message || '');

            const isElevated = ['CRITICAL', 'HIGH', 'WARNING'].includes(item.severity);
            const openByDefault = state.prefs.autoExpandElevated && isElevated;

            const card = document.createElement('div');
            card.className = `finding-card${openByDefault ? ' open' : ''}`;
            card.innerHTML = `
                <button type="button" class="finding-card-trigger" aria-expanded="${openByDefault ? 'true' : 'false'}">
                    <div class="finding-left">
                        <span class="sev-pill ${sev}">${sev}</span>
                        <span class="finding-title">${msg}</span>
                    </div>
                    <div class="finding-right">
                        <span class="finding-meta-badge">${category}</span>
                        <span class="finding-meta-badge">+${points} pts</span>
                        <svg class="chevron-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                            <polyline points="6 9 12 15 18 9"/>
                        </svg>
                    </div>
                </button>
                <div class="finding-details">
                    <div class="finding-attrs">
                        <div class="attr-block">
                            <span class="attr-label">Severity</span>
                            <span class="attr-val">${sev}</span>
                        </div>
                        <div class="attr-block">
                            <span class="attr-label">Confidence</span>
                            <span class="attr-val">${confidence}</span>
                        </div>
                        <div class="attr-block">
                            <span class="attr-label">Category</span>
                            <span class="attr-val">${category}</span>
                        </div>
                        <div class="attr-block">
                            <span class="attr-label">Source</span>
                            <span class="attr-val">${source}</span>
                        </div>
                    </div>
                    <div class="evidence-wrap">
                        <span class="attr-label">Evidence</span>
                        <div class="evidence-box">${evidence}</div>
                    </div>
                </div>
            `;

            const trigger = card.querySelector('.finding-card-trigger');
            trigger.addEventListener('click', () => {
                const isOpen = card.classList.toggle('open');
                trigger.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
            });

            fragment.appendChild(card);
        });

        dom.findingsListContainer.innerHTML = '';
        dom.findingsListContainer.appendChild(fragment);
    }

    function renderAnalysisModules(record) {
        const data = record.raw;
        const ext = String(data.file_extension || '').toLowerCase();
        const findings = Array.isArray(data.findings) ? data.findings : [];

        let activeModulesCount = 0;
        const cardsHtml = ANALYSIS_MODULES.map((mod) => {
            const applicable = mod.appliesTo(ext);
            const matched = findings.filter(mod.matcher);

            if (applicable) activeModulesCount += 1;

            let pillClass = 'na';
            let pillText = `N/A (${mod.naLabel})`;

            if (applicable) {
                const hasCriticalOrHigh = matched.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
                const hasWarningOrNotice = matched.some((f) => f.severity === 'WARNING' || f.severity === 'NOTICE');

                if (hasCriticalOrHigh) {
                    pillClass = 'critical';
                    pillText = `${matched.length} Finding${matched.length === 1 ? '' : 's'} · Elevated`;
                } else if (hasWarningOrNotice) {
                    pillClass = 'alert';
                    pillText = `${matched.length} Finding${matched.length === 1 ? '' : 's'} · Alert`;
                } else if (matched.length > 0) {
                    pillClass = 'clean';
                    pillText = `${matched.length} Info`;
                } else {
                    pillClass = 'na';
                    pillText = 'No Direct Findings';
                }
            }

            let bodyHtml = '';
            if (!applicable) {
                bodyHtml = `<div class="module-empty">Not applicable for <code class="inline-code">${escapeHtml(ext || 'this file')}</code> artifacts.</div>`;
            } else if (matched.length === 0) {
                if (mod.id === 'ocr_analysis') {
                    bodyHtml = `<div class="module-empty">No OCR error reported by backend; any extracted text findings appear under Text Analysis.</div>`;
                } else {
                    bodyHtml = `<div class="module-empty">No findings emitted by backend for this module.</div>`;
                }
            } else {
                bodyHtml = matched.map((f) => {
                    const sev = escapeHtml(f.severity || 'INFO');
                    const msg = escapeHtml(f.message || '');
                    const ev = escapeHtml(f.evidence || '');
                    const showEvidence = ev && ev !== msg;
                    return `
                        <div class="module-finding-row">
                            <div class="module-finding-top">
                                <span class="module-finding-msg">${msg}</span>
                                <span class="sev-pill ${sev}">${sev}</span>
                            </div>
                            ${showEvidence ? `<div class="module-finding-evidence">${ev}</div>` : ''}
                        </div>
                    `;
                }).join('');
            }

            return `
                <article class="module-card">
                    <div class="module-card-head">
                        <div>
                            <h3 class="module-title">${escapeHtml(mod.title)}</h3>
                            <p class="module-sub">${escapeHtml(mod.subtitle)}</p>
                        </div>
                        <span class="module-status-pill ${pillClass}">${pillText}</span>
                    </div>
                    <div class="module-card-body">
                        ${bodyHtml}
                    </div>
                </article>
            `;
        }).join('');

        dom.modulesActiveSummary.textContent = `${activeModulesCount} Active / 10 Modules`;
        dom.analysisModulesGrid.innerHTML = cardsHtml;
    }

    /* ================= OVERVIEW DASHBOARD ================= */
    function renderOverviewView() {
        const scans = state.scanHistory;
        const totalScanned = scans.length;

        let highRisk = 0;
        let mediumRisk = 0;
        let lowRisk = 0;
        let totalFindings = 0;

        const sevTotals = { critical: 0, high: 0, warning: 0, notice: 0, info: 0 };
        const categoryCounts = {};

        scans.forEach((rec) => {
            const d = rec.raw;
            const lvl = String(d.risk_level || '').toUpperCase();
            if (lvl === 'HIGH' || lvl === 'CRITICAL') highRisk += 1;
            else if (lvl === 'MEDIUM') mediumRisk += 1;
            else if (lvl === 'LOW') lowRisk += 1;

            const b = d.breakdown || {};
            sevTotals.critical += Number(b.critical || 0);
            sevTotals.high += Number(b.high || 0);
            sevTotals.warning += Number(b.warning || 0);
            sevTotals.notice += Number(b.notice || 0);
            sevTotals.info += Number(b.info || 0);
            totalFindings += Number(b.total || (d.findings ? d.findings.length : 0));

            const cats = d.categories || {};
            Object.keys(cats).forEach((cat) => {
                const count = Array.isArray(cats[cat]) ? cats[cat].length : 0;
                categoryCounts[cat] = (categoryCounts[cat] || 0) + count;
            });
        });

        dom.kpiTotalScanned.textContent = String(totalScanned);
        dom.kpiTotalFindingsSub.textContent = `${totalFindings} finding${totalFindings === 1 ? '' : 's'} recorded`;
        dom.kpiHighRisk.textContent = String(highRisk);
        dom.kpiMediumRisk.textContent = String(mediumRisk);
        dom.kpiLowRisk.textContent = String(lowRisk);
        dom.overviewFindingsTotalBadge.textContent = `${totalFindings} Total`;

        // Severity Breakdown Card
        if (totalFindings === 0) {
            dom.overviewSeverityBody.innerHTML = `
                <div class="empty-state">
                    <div class="empty-title">No security findings recorded yet</div>
                    <div class="empty-desc">Scan a PDF or image artifact to view cumulative severity metrics from the backend engine.</div>
                </div>
            `;
        } else {
            const sevRows = [
                { key: 'critical', label: 'Critical', cls: 'seg-critical', count: sevTotals.critical },
                { key: 'high', label: 'High', cls: 'seg-high', count: sevTotals.high },
                { key: 'warning', label: 'Warning', cls: 'seg-warning', count: sevTotals.warning },
                { key: 'notice', label: 'Notice', cls: 'seg-notice', count: sevTotals.notice },
                { key: 'info', label: 'Informational', cls: 'seg-info', count: sevTotals.info }
            ];

            const segmentsHtml = sevRows.map((row) => {
                const pct = totalFindings > 0 ? (row.count / totalFindings) * 100 : 0;
                return `<div class="stacked-seg ${row.cls}" style="width: ${pct.toFixed(2)}%" title="${row.label}: ${row.count}"></div>`;
            }).join('');

            const legendHtml = sevRows.map((row) => {
                const pct = totalFindings > 0 ? ((row.count / totalFindings) * 100).toFixed(1) : '0.0';
                return `
                    <div class="legend-row">
                        <div class="legend-left">
                            <span class="legend-swatch ${row.cls}"></span>
                            <span>${row.label}</span>
                        </div>
                        <div class="legend-right">
                            <span>${row.count}</span>
                            <span class="legend-pct">${pct}%</span>
                        </div>
                    </div>
                `;
            }).join('');

            dom.overviewSeverityBody.innerHTML = `
                <div class="stacked-bar">${segmentsHtml}</div>
                <div class="severity-legend-list">${legendHtml}</div>
            `;
        }

        // Category Breakdown Card
        const catEntries = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1]);
        dom.overviewCategoriesCountBadge.textContent = `${catEntries.length} Categor${catEntries.length === 1 ? 'y' : 'ies'}`;

        if (catEntries.length === 0) {
            dom.overviewCategoryBody.innerHTML = `
                <div class="empty-state">
                    <div class="empty-title">No category breakdown available</div>
                    <div class="empty-desc">Category counts populate automatically from real <code class="inline-code">POST /api/scan</code> responses.</div>
                </div>
            `;
        } else {
            const maxCatCount = catEntries[0][1] || 1;
            const barsHtml = catEntries.map(([name, count]) => {
                const widthPct = (count / maxCatCount) * 100;
                return `
                    <div class="cat-bar-item">
                        <div class="cat-bar-top">
                            <span class="cat-bar-name">${escapeHtml(name)}</span>
                            <span class="cat-bar-count">${count}</span>
                        </div>
                        <div class="cat-bar-track">
                            <div class="cat-bar-fill" style="width: ${widthPct.toFixed(1)}%"></div>
                        </div>
                    </div>
                `;
            }).join('');

            dom.overviewCategoryBody.innerHTML = `<div class="category-bars-list">${barsHtml}</div>`;
        }

        // Recent Scan Activity
        if (scans.length === 0) {
            dom.overviewRecentContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-icon">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
                            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>
                        </svg>
                    </div>
                    <div class="empty-title">No files scanned in this session</div>
                    <div class="empty-desc">Upload a PDF or supported image in the File Scanner workspace to initiate analysis.</div>
                    <button type="button" class="btn btn-primary btn-sm" data-nav-target="scanner">Open File Scanner</button>
                </div>
            `;
            return;
        }

        const recentScans = scans.slice(0, 6);
        dom.overviewRecentContainer.innerHTML = buildScanTableHtml(recentScans);
        bindScanTableActions(dom.overviewRecentContainer);
    }

    /* ================= ANALYSIS HISTORY VIEW ================= */
    function renderHistoryView() {
        dom.navHistoryCount.textContent = String(state.scanHistory.length);

        const filtered = state.scanHistory.filter((rec) => {
            const d = rec.raw;
            const lvl = String(d.risk_level || '').toUpperCase();
            if (state.historyRiskFilter !== 'ALL' && lvl !== state.historyRiskFilter) {
                return false;
            }
            if (state.historySearchQuery) {
                const hay = [d.file_name, d.file_extension, rec.sha256 || ''].join(' ').toLowerCase();
                if (!hay.includes(state.historySearchQuery)) return false;
            }
            return true;
        });

        if (state.scanHistory.length === 0) {
            dom.historyTableContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-title">No scan history recorded</div>
                    <div class="empty-desc">Completed scans will appear here with risk scores, finding counts, and report links.</div>
                    <button type="button" class="btn btn-primary btn-sm" data-nav-target="scanner">Scan First File</button>
                </div>
            `;
            return;
        }

        if (filtered.length === 0) {
            dom.historyTableContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-title">No matching scan records</div>
                    <div class="empty-desc">Try clearing the search query or changing the risk level filter.</div>
                </div>
            `;
            return;
        }

        dom.historyTableContainer.innerHTML = buildScanTableHtml(filtered, { showExport: true });
        bindScanTableActions(dom.historyTableContainer);
    }

    function buildScanTableHtml(records, options = { showExport: false }) {
        const rowsHtml = records.map((rec) => {
            const d = rec.raw;
            const lvl = escapeHtml(String(d.risk_level || 'UNKNOWN').toUpperCase());
            const totalFindings = Number((d.breakdown && d.breakdown.total) || (d.findings ? d.findings.length : 0));
            const shaSnippet = rec.sha256 ? `SHA-256: ${rec.sha256.slice(0, 12)}...` : formatTimestamp(rec.timestampIso);
            const extLabel = escapeHtml((d.file_extension || '').replace('.', '').toUpperCase() || 'FILE');

            return `
                <tr>
                    <td class="td-file">
                        <div class="table-file-cell">
                            <span class="table-file-name">${escapeHtml(d.file_name || 'Unknown')}</span>
                            <span class="table-file-sub">${escapeHtml(shaSnippet)}</span>
                        </div>
                    </td>
                    <td data-label="Type"><span class="finding-meta-badge">${extLabel}</span></td>
                    <td data-label="Size"><span class="mono-inline">${formatBytes(Number(d.file_size || 0))}</span></td>
                    <td data-label="Scanned"><span class="mono-inline">${escapeHtml(formatTimestamp(rec.timestampIso))}</span></td>
                    <td data-label="Score"><span class="mono-inline">${Number(d.risk_score || 0)} pts</span></td>
                    <td data-label="Risk"><span class="risk-level-badge ${lvl}">${lvl}</span></td>
                    <td data-label="Findings"><span class="mono-inline">${totalFindings}</span></td>
                    <td class="td-actions">
                        <div class="table-actions">
                            <button type="button" class="btn btn-secondary btn-sm" data-action="inspect" data-scan-id="${escapeHtml(rec.id)}">Inspect</button>
                            <button type="button" class="btn btn-ghost btn-sm" data-action="report" data-scan-id="${escapeHtml(rec.id)}">Report</button>
                            ${options.showExport ? `<button type="button" class="btn btn-ghost btn-sm" data-action="export" data-scan-id="${escapeHtml(rec.id)}">JSON</button>` : ''}
                        </div>
                    </td>
                </tr>
            `;
        }).join('');

        return `
            <div class="table-wrap">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Artifact</th>
                            <th>Type</th>
                            <th>Size</th>
                            <th>Timestamp</th>
                            <th>Risk Score</th>
                            <th>Risk Level</th>
                            <th>Findings</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${rowsHtml}
                    </tbody>
                </table>
            </div>
        `;
    }

    function bindScanTableActions(container) {
        container.querySelectorAll('button[data-action][data-scan-id]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const scanId = btn.dataset.scanId;
                const action = btn.dataset.action;
                const record = getScanById(scanId);
                if (!record) return;

                if (action === 'inspect') {
                    state.activeScanId = record.id;
                    state.findingsSeverityFilter = 'ALL';
                    state.findingsCategoryFilter = 'ALL';
                    state.findingsSearchQuery = '';
                    dom.findingsSearchInput.value = '';
                    renderScannerResults(record);
                    dom.scanCompletionBanner.classList.add('hidden');
                    dom.scannerResultsContainer.classList.remove('hidden');
                    navigateTo('scanner');
                } else if (action === 'report') {
                    state.activeReportId = record.id;
                    renderReportsView();
                    navigateTo('reports');
                } else if (action === 'export') {
                    downloadJsonReport(record);
                }
            });
        });
    }

    /* ================= SECURITY REPORTS VIEW ================= */
    function renderReportsView() {
        const scans = state.scanHistory;
        if (scans.length === 0) {
            dom.reportSelect.innerHTML = '<option value="">No completed scans available</option>';
            dom.reportCopyJsonBtn.disabled = true;
            dom.reportDownloadJsonBtn.disabled = true;
            dom.reportPrintBtn.disabled = true;
            dom.reportDocumentContainer.innerHTML = `
                <article class="panel">
                    <div class="empty-state">
                        <div class="empty-title">No forensic reports available</div>
                        <div class="empty-desc">Run an analysis in the File Scanner workspace to generate a structured security report and JSON export.</div>
                        <button type="button" class="btn btn-primary btn-sm" data-nav-target="scanner">Open File Scanner</button>
                    </div>
                </article>
            `;
            return;
        }

        if (!state.activeReportId || !getScanById(state.activeReportId)) {
            state.activeReportId = scans[0].id;
        }

        dom.reportSelect.innerHTML = scans.map((rec) => {
            const d = rec.raw;
            const selected = rec.id === state.activeReportId ? 'selected' : '';
            return `<option value="${escapeHtml(rec.id)}" ${selected}>${escapeHtml(d.file_name)} — ${escapeHtml(d.risk_level)} (${d.risk_score} pts · ${escapeHtml(formatTimestamp(rec.timestampIso))})</option>`;
        }).join('');

        dom.reportCopyJsonBtn.disabled = false;
        dom.reportDownloadJsonBtn.disabled = false;
        dom.reportPrintBtn.disabled = false;

        const record = getScanById(state.activeReportId);
        const d = record.raw;
        const b = d.breakdown || {};
        const lvl = escapeHtml(String(d.risk_level || 'UNKNOWN').toUpperCase());
        const findings = Array.isArray(d.findings) ? d.findings : [];
        const categories = d.categories || {};

        const categoryRowsHtml = Object.keys(categories).length === 0
            ? '<div class="empty-state"><div class="empty-desc">No categories returned by backend.</div></div>'
            : Object.entries(categories).map(([cat, list]) => `
                <div class="spec-row">
                    <span class="spec-key">${escapeHtml(cat)}</span>
                    <span class="spec-val mono-inline">${Array.isArray(list) ? list.length : 0} finding(s)</span>
                </div>
            `).join('');

        const findingsTableHtml = findings.length === 0
            ? '<div class="empty-state"><div class="empty-desc">No findings recorded for this artifact.</div></div>'
            : `
                <div class="table-wrap">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Finding Title</th>
                                <th>Severity</th>
                                <th>Pts</th>
                                <th>Confidence</th>
                                <th>Category</th>
                                <th>Source</th>
                                <th>Evidence</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${findings.map((f, idx) => {
                                const sev = escapeHtml(f.severity || 'INFO');
                                return `
                                    <tr>
                                        <td data-label="#"><span class="mono-inline">${idx + 1}</span></td>
                                        <td class="td-wrap" data-label="Title"><strong>${escapeHtml(f.message || '')}</strong></td>
                                        <td data-label="Severity"><span class="sev-pill ${sev}">${sev}</span></td>
                                        <td data-label="Points"><span class="mono-inline">+${Number(f.points || 0)}</span></td>
                                        <td data-label="Confidence"><span class="mono-inline">${escapeHtml(f.confidence || 'LOW')}</span></td>
                                        <td data-label="Category">${escapeHtml(f.category || 'General')}</td>
                                        <td data-label="Source">${escapeHtml(f.source || 'Unknown')}</td>
                                        <td class="td-wrap" data-label="Evidence"><span class="mono-inline">${escapeHtml(f.evidence || '')}</span></td>
                                    </tr>
                                `;
                            }).join('')}
                        </tbody>
                    </table>
                </div>
            `;

        dom.reportDocumentContainer.innerHTML = `
            <div class="report-document">
                <article class="panel report-cover">
                    <div>
                        <div class="report-brand-kicker">DIGITAL GHOST · FORENSIC SECURITY REPORT</div>
                        <h2 class="report-doc-title">${escapeHtml(d.file_name || 'Artifact Report')}</h2>
                        <p class="panel-subtitle">Report ID: <code class="inline-code">${escapeHtml(record.id)}</code> &bull; Recorded: ${escapeHtml(formatTimestamp(record.timestampIso))}</p>
                    </div>
                    <span class="risk-level-badge ${lvl}">${lvl} RISK · ${Number(d.risk_score || 0)} PTS</span>
                </article>

                <article class="panel">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">1. File Information &amp; Scan Metadata</h3>
                            <p class="panel-subtitle">Artifact attributes reported by backend and client ingestion</p>
                        </div>
                    </div>
                    <div class="panel-body">
                        <div class="report-meta-grid">
                            <div class="report-kv">
                                <span class="report-kv-label">File Name</span>
                                <span class="report-kv-value mono-inline">${escapeHtml(d.file_name || '—')}</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">File Size</span>
                                <span class="report-kv-value mono-inline">${formatBytes(Number(d.file_size || 0))} (${Number(d.file_size || 0).toLocaleString()} B)</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">Extension</span>
                                <span class="report-kv-value mono-inline">${escapeHtml(d.file_extension || '—')}</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">Scan Timestamp (Local)</span>
                                <span class="report-kv-value mono-inline">${escapeHtml(formatTimestamp(record.timestampIso))}</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">SHA-256 (Client)</span>
                                <span class="report-kv-value mono-inline">${escapeHtml(record.sha256 || 'Not available')}</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">Engine Processing Time</span>
                                <span class="report-kv-value mono-inline">${record.durationMs ? `${(record.durationMs / 1000).toFixed(2)}s` : '—'}</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">Risk Score</span>
                                <span class="report-kv-value mono-inline">${Number(d.risk_score || 0)} points</span>
                            </div>
                            <div class="report-kv">
                                <span class="report-kv-label">Risk Level</span>
                                <span class="report-kv-value mono-inline">${lvl}</span>
                            </div>
                        </div>
                    </div>
                </article>

                <article class="panel">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">2. Risk Assessment</h3>
                            <p class="panel-subtitle">Summary evaluation returned by <code class="inline-code">main.py</code></p>
                        </div>
                    </div>
                    <div class="panel-body">
                        <p style="color: var(--text-primary); font-size: 14px;">${escapeHtml(d.risk_description || 'No description returned.')}</p>
                    </div>
                </article>

                <div class="analytics-grid">
                    <article class="panel">
                        <div class="panel-header">
                            <div>
                                <h3 class="panel-title">3. Severity Breakdown</h3>
                                <p class="panel-subtitle">Counts across backend severity tiers</p>
                            </div>
                            <span class="panel-meta-tag">${Number(b.total || findings.length)} Total</span>
                        </div>
                        <div class="panel-body">
                            <div class="spec-table">
                                <div class="spec-row"><span class="spec-key"><span class="sev-pill CRITICAL">CRITICAL</span></span><span class="spec-val mono-inline">${Number(b.critical || 0)}</span></div>
                                <div class="spec-row"><span class="spec-key"><span class="sev-pill HIGH">HIGH</span></span><span class="spec-val mono-inline">${Number(b.high || 0)}</span></div>
                                <div class="spec-row"><span class="spec-key"><span class="sev-pill WARNING">WARNING</span></span><span class="spec-val mono-inline">${Number(b.warning || 0)}</span></div>
                                <div class="spec-row"><span class="spec-key"><span class="sev-pill NOTICE">NOTICE</span></span><span class="spec-val mono-inline">${Number(b.notice || 0)}</span></div>
                                <div class="spec-row"><span class="spec-key"><span class="sev-pill INFO">INFO</span></span><span class="spec-val mono-inline">${Number(b.info || 0)}</span></div>
                            </div>
                        </div>
                    </article>

                    <article class="panel">
                        <div class="panel-header">
                            <div>
                                <h3 class="panel-title">4. Category Breakdown</h3>
                                <p class="panel-subtitle">Findings grouped by backend category field</p>
                            </div>
                        </div>
                        <div class="panel-body">
                            <div class="spec-table">${categoryRowsHtml}</div>
                        </div>
                    </article>
                </div>

                <article class="panel">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">5. Findings &amp; Evidence Ledger</h3>
                            <p class="panel-subtitle">Complete forensic record from <code class="inline-code">POST /api/scan</code></p>
                        </div>
                    </div>
                    <div class="panel-body no-pad">
                        ${findingsTableHtml}
                    </div>
                </article>

                <article class="panel">
                    <div class="panel-header">
                        <div>
                            <h3 class="panel-title">6. Raw Backend JSON Payload</h3>
                            <p class="panel-subtitle">Unmodified JSON output returned by <code class="inline-code">run_analysis_dict</code></p>
                        </div>
                        <button type="button" class="btn btn-ghost btn-sm" id="toggleReportJsonBtn">Show / Hide JSON</button>
                    </div>
                    <div class="panel-body hidden" id="reportRawJsonBody">
                        <pre class="json-viewer-pre"><code>${escapeHtml(JSON.stringify(d, null, 2))}</code></pre>
                    </div>
                </article>
            </div>
        `;

        const toggleBtn = document.getElementById('toggleReportJsonBtn');
        const jsonBody = document.getElementById('reportRawJsonBody');
        if (toggleBtn && jsonBody) {
            toggleBtn.addEventListener('click', () => {
                jsonBody.classList.toggle('hidden');
            });
        }
    }

    /* ================= STORAGE & HELPERS ================= */
    function loadPreferences() {
        try {
            const raw = localStorage.getItem(STORAGE_PREFS_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                state.prefs = { ...state.prefs, ...parsed };
            }
        } catch (_) {}
    }

    function savePreferences() {
        try {
            localStorage.setItem(STORAGE_PREFS_KEY, JSON.stringify(state.prefs));
        } catch (_) {}
    }

    function applyPreferencesToUI() {
        dom.prefPersistHistory.checked = Boolean(state.prefs.persistHistory);
        dom.prefAutoExpandElevated.checked = Boolean(state.prefs.autoExpandElevated);
        dom.prefDefaultView.value = state.prefs.defaultView || 'overview';
    }

    function loadHistory() {
        if (!state.prefs.persistHistory) return;
        try {
            const raw = localStorage.getItem(STORAGE_HISTORY_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                if (Array.isArray(parsed)) {
                    state.scanHistory = parsed.filter((item) => item && item.id && item.raw);
                    if (state.scanHistory.length > 0) {
                        state.activeReportId = state.scanHistory[0].id;
                    }
                }
            }
        } catch (_) {}
    }

    function saveHistory() {
        if (!state.prefs.persistHistory) return;
        try {
            localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(state.scanHistory.slice(0, 50)));
        } catch (_) {}
    }

    function addScanRecord(record) {
        state.scanHistory.unshift(record);
        if (state.scanHistory.length > 50) {
            state.scanHistory = state.scanHistory.slice(0, 50);
        }
        saveHistory();
    }

    function clearAllHistory() {
        state.scanHistory = [];
        state.activeScanId = null;
        state.activeReportId = null;
        try {
            localStorage.removeItem(STORAGE_HISTORY_KEY);
        } catch (_) {}
        dom.scannerResultsContainer.classList.add('hidden');
        dom.scanCompletionBanner.classList.add('hidden');
        refreshAllViews();
    }

    function getScanById(id) {
        if (!id) return null;
        return state.scanHistory.find((rec) => rec.id === id) || null;
    }

    function refreshAllViews() {
        renderOverviewView();
        renderHistoryView();
        renderReportsView();
    }

    function downloadJsonReport(record) {
        const payload = JSON.stringify(record.raw, null, 2);
        const blob = new Blob([payload], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        const safeBase = (record.raw.file_name || 'digital-ghost-report').replace(/[^a-zA-Z0-9._-]/g, '_');
        a.href = url;
        a.download = `${safeBase}.digital-ghost-report.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast(`Exported JSON report for ${record.raw.file_name}.`, 'success');
    }

    function showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.textContent = message;
        dom.toastContainer.appendChild(toast);
        window.setTimeout(() => {
            toast.remove();
        }, 3600);
    }

    function getExtension(filename) {
        if (!filename || !filename.includes('.')) return '';
        return filename.split('.').pop().trim().toLowerCase();
    }

    function formatBytes(bytes) {
        if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB'];
        const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
        const val = bytes / Math.pow(1024, i);
        return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[i]}`;
    }

    function formatTimestamp(isoString) {
        if (!isoString) return '—';
        const dt = new Date(isoString);
        if (Number.isNaN(dt.getTime())) return isoString;
        return dt.toLocaleString(undefined, {
            year: 'numeric',
            month: 'short',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    }

    function escapeHtml(value) {
        if (value === null || value === undefined) return '';
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }
})();
