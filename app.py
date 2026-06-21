#!/usr/bin/env python3
"""
Headless Google Credential Checker - Local Web UI (Flask + SSE)
Run with: python app.py
Then open http://127.0.0.1:5000 in your browser.
"""

import sys
import subprocess
import os
import logging

# --- Auto-install dependencies on new PC (if not already installed) ---
REQUIRED = ["selenium", "webdriver-manager", "flask"]

def _ensure_dependencies():
    """Check if required packages are installed. If not, install from requirements.txt and restart."""
    missing = []
    for pkg in REQUIRED:
        import_name = pkg.replace("-", "_")
        try:
            __import__(import_name)
        except ImportError:
            missing.append(pkg)

    if not missing:
        return  # All good

    if not os.path.isfile("requirements.txt"):
        print("[ERROR] requirements.txt not found in the current folder.")
        print("Please make sure you are running this from the project directory.")
        sys.exit(1)

    print(f"[SETUP] Missing dependencies: {', '.join(missing)}")
    print("[SETUP] Installing from requirements.txt (this may take a minute on first run)...")

    try:
        # Use the same python interpreter that is running this script
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
            stdout=sys.stdout,
            stderr=subprocess.STDOUT
        )
        print("[SETUP] Dependencies installed successfully!")
        print("[SETUP] Restarting the application...\n")
        # Restart the current script so the newly installed packages are loaded
        os.execv(sys.executable, [sys.executable] + sys.argv)
    except Exception as e:
        print(f"[ERROR] Failed to auto-install dependencies: {e}")
        print("Please run this command manually in your terminal and then try again:")
        print("    pip install -r requirements.txt")
        sys.exit(1)

_ensure_dependencies()

# --- Now safe to import third-party packages ---
from flask import Flask, render_template_string, request, Response, jsonify, send_file
import json
import time
import uuid
import zipfile
import io
import threading
import queue as _queue
from concurrent.futures import ThreadPoolExecutor, as_completed
from main import check_password_via_browser, MAX_WORKERS  # reuse the robust checker + worker count

# Setup logging
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)

# In-memory jobs for SSE progress (single-user localhost tool)
JOBS = {}
CANCELLED = set()  # job_ids the user asked to stop


def parse_credentials(raw_text: str):
    """Parse textarea content into list of (email, password) tuples. Ignores # comments and blank lines."""
    lines = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            email, password = [x.strip() for x in line.split(":", 1)]
            if email and password:
                lines.append((email, password))
    return lines


RESULT_FILES = {
    "check_password.txt": "Full log of every check (email:password => status)",
    "success_cred.txt": "Only the credentials that were accepted (correct password)",
    "wrong_cred.txt": "Only the credentials that failed (wrong password or blocked)",
}


def get_file_stats(filename):
    """Return useful metadata about a result file."""
    if not os.path.isfile(filename):
        return {"exists": False, "size": 0, "lines": 0, "size_human": "0 B"}

    size = os.path.getsize(filename)
    lines = 0
    try:
        with open(filename, "r", encoding="utf-8", errors="ignore") as f:
            lines = sum(1 for _ in f)
    except Exception:
        pass

    # Human readable size
    if size < 1024:
        size_human = f"{size} B"
    elif size < 1024 * 1024:
        size_human = f"{size/1024:.1f} KB"
    else:
        size_human = f"{size/(1024*1024):.1f} MB"

    return {
        "exists": True,
        "size": size,
        "lines": lines,
        "size_human": size_human,
    }


def create_results_zip():
    """Create an in-memory ZIP containing all three result files (if they exist)."""
    mem_zip = io.BytesIO()
    with zipfile.ZipFile(mem_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in RESULT_FILES.keys():
            if os.path.isfile(fname):
                zf.write(fname, arcname=fname)
    mem_zip.seek(0)
    return mem_zip


# --- Best-in-class, user-friendly UI (modern, clean, professional) ---
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Google Credentials Checker</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    <style>
        :root {
            --primary: #2563eb;
            --success: #10b981;
            --danger: #ef4444;
            --warning: #f59e0b;
        }
        
        /* Dark Mode Support */
        [data-theme="dark"] {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-tertiary: #334155;
            --text-primary: #f1f5f9;
            --text-secondary: #cbd5e1;
            --text-tertiary: #94a3b8;
            --border-color: #475569;
        }
        
        [data-theme="light"] {
            --bg-primary: #ffffff;
            --bg-secondary: #f8fafc;
            --bg-tertiary: #f1e7ff;
            --text-primary: #0f172a;
            --text-secondary: #334155;
            --text-tertiary: #64748b;
            --border-color: #e2e8f0;
        }
        
        body {
            background: linear-gradient(135deg, var(--bg-secondary) 0%, var(--bg-tertiary) 100%);
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            color: var(--text-primary);
            transition: background 0.3s ease;
        }
        
        .main-container { max-width: 1180px; margin: 0 auto; padding: 1.5rem 1rem; }
        
        .glass-card {
            background: var(--bg-primary);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            box-shadow: 0 10px 25px -5px rgb(0 0 0 / 0.08), 0 8px 10px -6px rgb(0 0 0 / 0.08);
            transition: all 0.3s ease;
        }
        
        .section-header {
            font-size: 1.05rem;
            font-weight: 700;
            color: var(--text-primary);
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .log-console {
            background: #0f172a;
            color: #e0f2fe;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
            height: 320px;
            overflow-y: auto;
            padding: 14px 16px;
            border-radius: 12px;
            font-size: 13.2px;
            line-height: 1.6;
            box-shadow: inset 0 2px 4px 0 rgb(0 0 0 / 0.3);
            border: 1px solid #1e2937;
        }
        
        .log-line { margin: 3px 0; white-space: pre-wrap; word-break: break-all; }
        .log-correct { color: #4ade80; font-weight: 600; }
        .log-incorrect { color: #f87171; font-weight: 600; }
        .log-error { color: #ff6b6b; font-weight: 700; }
        .log-info { color: #94a3b8; }
        .log-warning { color: #fbbf24; font-weight: 500; }
        .log-timestamp { color: #64748b; font-size: 11px; margin-right: 6px; }
        
        .progress-modern {
            height: 32px;
            border-radius: 9999px;
            background: var(--bg-tertiary);
            overflow: hidden;
            border: 1px solid var(--border-color);
        }
        
        .progress-modern .progress-bar {
            font-weight: 700;
            font-size: 13px;
            transition: width 0.4s cubic-bezier(0.4, 0, 0.2, 1);
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .stat-pill {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 9999px;
            padding: 6px 16px;
            font-size: 0.875rem;
            font-weight: 600;
            color: var(--text-primary);
            transition: all 0.2s ease;
        }
        
        .stat-pill:hover {
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
        }
        
        .file-card {
            border: 1px solid var(--border-color);
            border-radius: 14px;
            transition: all 0.2s cubic-bezier(0.4, 0.0, 0.2, 1);
            background: var(--bg-primary);
        }
        
        .file-card:hover {
            box-shadow: 0 10px 15px -3px rgb(0 0 0 / 0.05);
            border-color: var(--primary);
            transform: translateY(-2px);
        }
        
        .status-badge {
            font-size: 0.875rem;
            font-weight: 600;
            padding: 0.35rem 0.85rem;
            border-radius: 9999px;
        }
        
        .credential-textarea {
            font-family: ui-monospace, monospace;
            font-size: 14px;
            line-height: 1.45;
            border: 2px solid var(--border-color);
            background: var(--bg-primary);
            color: var(--text-primary);
            transition: all 0.2s;
        }
        
        .credential-textarea:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
        }
        
        .metric {
            text-align: center;
        }
        
        .metric-value {
            font-size: 1.65rem;
            font-weight: 800;
            line-height: 1;
        }
        
        .metric-label {
            font-size: 0.75rem;
            font-weight: 600;
            color: var(--text-tertiary);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .download-btn {
            font-weight: 600;
            padding: 0.5rem 1.1rem;
            border-radius: 10px;
        }
        
        .app-header {
            background: var(--bg-primary);
            border-bottom: 1px solid var(--border-color);
            box-shadow: 0 2px 4px -1px rgb(0 0 0 / 0.03);
        }
        
        .theme-toggle {
            cursor: pointer;
            transition: all 0.3s ease;
            padding: 8px 12px;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            background: var(--bg-secondary);
            color: var(--text-primary);
        }
        
        .theme-toggle:hover {
            background: var(--border-color);
        }
        
        .alert-custom {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            color: var(--text-primary);
            border-radius: 10px;
        }
        
        .error-box {
            background: rgba(239, 68, 68, 0.1);
            border-left: 4px solid #ef4444;
            color: var(--text-primary);
            padding: 12px 16px;
            border-radius: 8px;
            margin-top: 12px;
            font-size: 13px;
        }
        
        .success-box {
            background: rgba(16, 185, 129, 0.1);
            border-left: 4px solid #10b981;
            color: var(--text-primary);
            padding: 12px 16px;
            border-radius: 8px;
            margin-top: 12px;
            font-size: 13px;
        }
        
        .info-box {
            background: rgba(37, 99, 235, 0.1);
            border-left: 4px solid #2563eb;
            color: var(--text-primary);
            padding: 12px 16px;
            border-radius: 8px;
            margin-top: 12px;
            font-size: 13px;
        }
        
        .spinner-dots {
            display: inline-block;
        }
        
        .spinner-dots::after {
            content: '';
            animation: dots 1.4s infinite;
        }
        
        @keyframes dots {
            0%, 20% { content: '.'; }
            40% { content: '..'; }
            60%, 100% { content: '...'; }
        }
        
        /* Speed indicator */
        .speed-indicator {
            font-size: 0.85rem;
            padding: 6px 12px;
            border-radius: 8px;
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            font-weight: 600;
        }
    </style>
</head>
<body data-theme="light">
    <!-- Top bar -->
    <div class="app-header mb-4">
        <div class="main-container d-flex align-items-center justify-content-between">
            <div class="d-flex align-items-center gap-3">
                <div class="d-flex align-items-center justify-content-center bg-primary text-white rounded-3" style="width:44px;height:44px;font-size:1.6rem;">
                    🔐
                </div>
                <div>
                    <h1 class="h4 fw-bold mb-0">Google Credential Checker</h1>
                    <p class="text-muted small mb-0">Real-time headless checker</p>
                </div>
            </div>
            <div class="d-flex align-items-center gap-2">
                <span class="badge bg-light text-dark px-3 py-2">127.0.0.1:5000</span>
                <button id="themeToggle" class="theme-toggle" title="Toggle Dark/Light Mode">
                    <i class="bi bi-moon-stars-fill"></i>
                </button>
                <button onclick="window.location.reload()" class="btn btn-sm btn-outline-secondary">
                    <i class="bi bi-arrow-clockwise"></i>
                </button>
            </div>
        </div>
    </div>

    <div class="main-container">

        <div class="row g-4">
            <!-- LEFT COLUMN: INPUT -->
            <div class="col-lg-5">
                <div class="glass-card p-4 h-100">
                    <div class="section-header mb-3">
                        <i class="bi bi-list-check fs-5 text-primary"></i>
                        <span>Credentials to Check</span>
                    </div>

                    <div class="mb-2">
                        <textarea id="credentials" class="form-control credential-textarea" rows="9"
                            placeholder="user1@gmail.com:MyPass123&#10;user2@gmail.com:Pass456&#10;# Comments are ignored&#10;"></textarea>
                    </div>

                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <div class="small" style="color: var(--text-secondary);">
                            <span id="lineCount">0</span> accounts detected
                        </div>
                        <button id="loadSampleBtn" class="btn btn-sm btn-outline-secondary d-flex align-items-center gap-1">
                            <i class="bi bi-file-earmark-text"></i>
                            <span>Load from email_list.txt</span>
                        </button>
                    </div>

                    <div class="d-grid gap-2">
                        <!-- Workers control -->
                        <div class="d-flex align-items-center gap-2 p-2 rounded-3" style="background:var(--bg-secondary);border:1px solid var(--border-color);">
                            <i class="bi bi-cpu text-primary"></i>
                            <label for="workersInput" class="small fw-semibold mb-0" style="white-space:nowrap; color: var(--text-primary);">Parallel Workers</label>
                            <input id="workersInput" type="number" class="form-control form-control-sm text-center fw-bold"
                                   min="1" max="10" value="3" style="width:70px;border-color:var(--border-color);background:var(--bg-primary);color:var(--text-primary);">
                            <span class="small" style="color: var(--text-tertiary);">Max 1–10</span>
                        </div>

                        <button id="startBtn" class="btn btn-primary btn-lg fw-semibold d-flex align-items-center justify-content-center gap-2">
                            <i class="bi bi-play-fill"></i>
                            <span>Start Check</span>
                        </button>
                        <div class="d-flex gap-2">
                            <button id="stopBtn" class="btn btn-outline-danger flex-fill d-none">
                                <i class="bi bi-stop-fill"></i> Stop
                            </button>
                            <button id="clearBtn" class="btn btn-outline-secondary flex-fill">
                                Clear Input
                            </button>
                        </div>
                        
                        <!-- Info boxes -->
                        <div class="info-box mt-3">
                            <i class="bi bi-info-circle"></i> <strong>Format:</strong> email@gmail.com:password (one per line)
                        </div>
                    </div>
                </div>
            </div>

            <!-- RIGHT COLUMN: LIVE PROGRESS + STATS -->
            <div class="col-lg-7">
                <!-- Progress Card -->
                <div class="glass-card p-4 mb-4" id="progressCard" style="display: none;">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <div class="section-header">
                            <i class="bi bi-speedometer2 text-primary"></i>
                            <span>Live Progress</span>
                        </div>
                        <div>
                            <span id="progressText" class="fw-bold text-primary fs-5">0 / 0</span>
                            <span class="speed-indicator ms-2" id="speedIndicator">-- checks/min</span>
                        </div>
                    </div>

                    <div class="progress-modern mb-3">
                        <div id="progressBar" class="progress-bar bg-primary" role="progressbar"
                             style="width: 0%; transition: width 0.3s ease;">0%</div>
                    </div>

                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <div id="currentStatus" class="small" style="color: var(--text-secondary);">Initializing...</div>
                        <div id="timeRemaining" class="small fw-semibold" style="color: var(--text-primary);">--:-- remaining</div>
                    </div>
                    
                    <div id="currentEmail" class="small" style="color: var(--text-secondary); word-break: break-all; max-height: 40px; overflow: auto;">
                        Waiting to start...
                    </div>

                    <!-- Live counters -->
                    <div class="row text-center mt-3 g-2">
                        <div class="col-4">
                            <div class="stat-pill">
                                <div class="metric">
                                    <div id="checkedCount" class="metric-value">0</div>
                                    <div class="metric-label">Checked</div>
                                </div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="stat-pill">
                                <div class="metric">
                                    <div id="correctCount" class="metric-value" style="color: #10b981;">0</div>
                                    <div class="metric-label">✅ Correct</div>
                                </div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="stat-pill">
                                <div class="metric">
                                    <div id="incorrectCount" class="metric-value" style="color: #ef4444;">0</div>
                                    <div class="metric-label">❌ Incorrect</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Live Log -->
                <div class="glass-card p-4">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <div class="section-header">
                            <i class="bi bi-terminal"></i>
                            <span>Live Log</span>
                        </div>
                        <button id="clearLogBtn" class="btn btn-sm btn-outline-secondary">
                            <i class="bi bi-trash3"></i> Clear
                        </button>
                    </div>
                    <div id="logConsole" class="log-console">Ready. Paste credentials and click Start.<br><span class="log-info">💡 Each check takes ~15–20 seconds.</span></div>
                </div>
            </div>
        </div>

        <!-- RESULTS & DOWNLOADS -->
        <div class="glass-card p-4 mt-4" id="resultsSection">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <div class="section-header">
                    <i class="bi bi-download text-success"></i>
                    <span>Results &amp; Downloads</span>
                </div>
                <button id="clearResultsBtn" class="btn btn-sm btn-outline-danger d-flex align-items-center gap-1">
                    <i class="bi bi-trash"></i>
                    <span>Clear All</span>
                </button>
            </div>

            <div id="noResultsState">
                <div class="text-center py-4" style="color: var(--text-tertiary);">
                    <i class="bi bi-folder2-open fs-2 d-block mb-2 opacity-50"></i>
                    <div class="small">No results yet.<br>Run a batch to generate the files below.</div>
                </div>
            </div>

            <div id="resultsContent" class="d-none">
                <div class="row g-3">
                    <!-- File cards will be injected by JS -->
                </div>

                <div class="mt-4 pt-3 border-top">
                    <button id="downloadAllBtn" class="btn btn-success btn-lg w-100 fw-bold d-flex align-items-center justify-content-center gap-2">
                        <i class="bi bi-file-zip"></i>
                        <span>Download All Results as ZIP</span>
                    </button>
                    <div class="text-center small" style="color: var(--text-tertiary); margin-top: 10px;">Includes all 3 result files</div>
                </div>
            </div>
        </div>
    </div>

    <!-- Preview Modal -->
    <div class="modal fade" id="previewModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-xl modal-dialog-scrollable">
            <div class="modal-content" style="background: var(--bg-primary); border: 1px solid var(--border-color);">
                <div class="modal-header" style="border-bottom: 1px solid var(--border-color);">
                    <h5 class="modal-title" id="previewModalTitle">File Preview</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body p-0">
                    <pre id="previewContent" class="p-3 m-0" style="max-height: 65vh; overflow:auto; background:#0f172a; color:#e0f2fe; font-size:13px; border-radius:0;"></pre>
                </div>
                <div class="modal-footer" style="border-top: 1px solid var(--border-color);">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>
                    <button type="button" class="btn btn-primary" id="downloadFromModalBtn">
                        <i class="bi bi-download"></i> Download
                    </button>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        // === Dark Mode Toggle ===
        const themeToggle = document.getElementById('themeToggle');
        const htmlElement = document.documentElement;
        
        // Load saved theme preference
        const savedTheme = localStorage.getItem('theme') || 'light';
        htmlElement.setAttribute('data-theme', savedTheme);
        updateThemeIcon(savedTheme);
        
        function updateThemeIcon(theme) {
            themeToggle.innerHTML = theme === 'dark' 
                ? '<i class="bi bi-sun-fill"></i>' 
                : '<i class="bi bi-moon-stars-fill"></i>';
        }
        
        themeToggle.addEventListener('click', () => {
            const currentTheme = htmlElement.getAttribute('data-theme');
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
            htmlElement.setAttribute('data-theme', newTheme);
            localStorage.setItem('theme', newTheme);
            updateThemeIcon(newTheme);
        });
        
        // === Elements ===
        const startBtn = document.getElementById('startBtn');
        const stopBtn = document.getElementById('stopBtn');
        const clearBtn = document.getElementById('clearBtn');
        const loadSampleBtn = document.getElementById('loadSampleBtn');
        const workersInput = document.getElementById('workersInput');
        const credentialsTA = document.getElementById('credentials');
        const progressCard = document.getElementById('progressCard');
        const progressBar = document.getElementById('progressBar');
        const progressText = document.getElementById('progressText');
        const currentStatus = document.getElementById('currentStatus');
        const currentEmailEl = document.getElementById('currentEmail');
        const logConsole = document.getElementById('logConsole');
        const clearLogBtn = document.getElementById('clearLogBtn');
        const lineCountEl = document.getElementById('lineCount');
        const speedIndicator = document.getElementById('speedIndicator');
        const timeRemaining = document.getElementById('timeRemaining');

        const resultsSection = document.getElementById('resultsSection');
        const noResultsState = document.getElementById('noResultsState');
        const resultsContent = document.getElementById('resultsContent');
        const downloadAllBtn = document.getElementById('downloadAllBtn');
        const clearResultsBtn = document.getElementById('clearResultsBtn');

        // Live counters
        const checkedCount = document.getElementById('checkedCount');
        const correctCount = document.getElementById('correctCount');
        const incorrectCount = document.getElementById('incorrectCount');

        let currentEventSource = null;
        let currentJobId = null;
        let currentCorrect = 0;
        let currentIncorrect = 0;
        let previewCurrentFile = null;
        let startTime = null;
        let totalCredentials = 0;

        // === Bootstrap modal ===
        const previewModal = new bootstrap.Modal(document.getElementById('previewModal'));
        const previewContent = document.getElementById('previewContent');
        const previewModalTitle = document.getElementById('previewModalTitle');
        const downloadFromModalBtn = document.getElementById('downloadFromModalBtn');

        // === Utility ===
        function formatTime(seconds) {
            if (seconds < 60) return `${Math.round(seconds)}s`;
            const m = Math.floor(seconds / 60);
            const s = seconds % 60;
            return `${m}m ${s}s`;
        }

        function appendLog(text, type = 'info') {
            const now = new Date();
            const ts = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

            const div = document.createElement('div');
            div.className = `log-line log-${type}`;

            const spanTs = document.createElement('span');
            spanTs.className = 'log-timestamp';
            spanTs.textContent = `[${ts}]`;

            div.appendChild(spanTs);
            div.appendChild(document.createTextNode(' ' + text));
            logConsole.appendChild(div);
            logConsole.scrollTop = logConsole.scrollHeight;
        }

        function updateLineCount() {
            const raw = credentialsTA.value.trim();
            const lines = raw ? raw.split(String.fromCharCode(10)).filter(l => l.trim() && !l.trim().startsWith('#')).length : 0;
            lineCountEl.textContent = lines;
            totalCredentials = lines;

            // Rough time estimate
            if (lines > 0) {
                const est = Math.round(lines * 17);
                lineCountEl.title = `Estimated time: ~${formatTime(est)}`;
            }
        }

        credentialsTA.addEventListener('input', updateLineCount);

        function setRunningState(running) {
            startBtn.disabled = running;
            clearBtn.disabled = running;
            loadSampleBtn.disabled = running;
            credentialsTA.disabled = running;
            workersInput.disabled = running;

            if (running) {
                stopBtn.classList.remove('d-none');
                stopBtn.disabled = false;
            } else {
                stopBtn.classList.add('d-none');
            }
        }

        function resetProgressUI() {
            progressCard.style.display = 'none';
            currentEmailEl.textContent = 'Waiting to start...';
            progressBar.style.width = '0%';
            progressBar.textContent = '0%';
            checkedCount.textContent = '0';
            correctCount.textContent = '0';
            incorrectCount.textContent = '0';
            speedIndicator.textContent = '-- checks/min';
            timeRemaining.textContent = '--:-- remaining';
            currentCorrect = 0;
            currentIncorrect = 0;
            startTime = null;
        }

        // === File cards renderer ===
        function renderResultsCards(fileStats) {
            let container = resultsContent.querySelector('.row');
            if (!container) {
                container = document.createElement('div');
                container.className = 'row g-3';
                resultsContent.appendChild(container);
            }
            container.innerHTML = '';

            const order = ['check_password.txt', 'success_cred.txt', 'wrong_cred.txt'];
            const labels = {
                'check_password.txt': { icon: 'bi-journal-text', color: 'text-primary', desc: '📋 Complete audit log' },
                'success_cred.txt': { icon: 'bi-check-circle', color: 'text-success', desc: '✅ Valid credentials' },
                'wrong_cred.txt': { icon: 'bi-x-circle', color: 'text-danger', desc: '❌ Invalid credentials' },
            };

            order.forEach(filename => {
                const stat = fileStats[filename] || { exists: false, size_human: '—', lines: 0 };
                if (!stat.exists) return;

                const col = document.createElement('div');
                col.className = 'col-md-4';
                col.innerHTML = `
                    <div class="file-card p-3">
                        <div class="d-flex align-items-start">
                            <i class="bi ${labels[filename].icon} ${labels[filename].color} fs-2 me-3"></i>
                            <div class="flex-grow-1">
                                <div class="fw-bold">${filename}</div>
                                <div class="small" style="color: var(--text-tertiary);">${labels[filename].desc}</div>
                                <div class="mt-2 d-flex align-items-center gap-2">
                                    <span class="badge bg-light text-dark">${stat.size_human}</span>
                                    <span class="badge bg-light text-dark">${stat.lines} lines</span>
                                </div>
                            </div>
                        </div>

                        <div class="d-flex gap-2 mt-3">
                            <button class="btn btn-sm btn-outline-secondary flex-fill preview-btn" data-file="${filename}">
                                <i class="bi bi-eye"></i> Preview
                            </button>
                            <button class="btn btn-sm btn-primary flex-fill download-btn" data-file="${filename}">
                                <i class="bi bi-download"></i> Download
                            </button>
                        </div>
                    </div>
                `;
                container.appendChild(col);
            });

            // Wire buttons
            container.querySelectorAll('.preview-btn').forEach(btn => {
                btn.addEventListener('click', () => {
                    const file = btn.dataset.file;
                    previewFile(file);
                });
            });
            container.querySelectorAll('.download-btn').forEach(btn => {
                btn.addEventListener('click', () => {
                    const file = btn.dataset.file;
                    window.location.href = `/download/${file}`;
                });
            });

            noResultsState.classList.add('d-none');
            resultsContent.classList.remove('d-none');
        }

        function previewFile(filename) {
            previewModalTitle.textContent = filename;
            previewCurrentFile = filename;
            previewContent.textContent = 'Loading...';

            fetch(`/results/${filename}`)
                .then(r => r.ok ? r.text() : Promise.reject(r.statusText))
                .then(text => {
                    previewContent.textContent = text || '(empty file)';
                    previewModal.show();
                })
                .catch(() => {
                    previewContent.textContent = '❌ Could not load file content.';
                    previewModal.show();
                });
        }

        downloadFromModalBtn.addEventListener('click', () => {
            if (previewCurrentFile) {
                window.location.href = `/download/${previewCurrentFile}`;
            }
        });

        // === Main SSE logic ===
        async function startCheck() {
            const raw = credentialsTA.value.trim();
            if (!raw) {
                appendLog('❌ Error: Please paste at least one email:password pair.', 'error');
                showErrorNotification('No credentials provided', 'Please enter at least one credential in email:password format.');
                return;
            }

            resetProgressUI();
            logConsole.innerHTML = '';
            setRunningState(true);
            startTime = Date.now();

            try {
                const workers = Math.max(1, Math.min(10, parseInt(workersInput.value) || 3));
                appendLog(`🚀 Starting batch check with ${workers} parallel worker${workers > 1 ? 's' : ''}...`, 'info');
                
                const resp = await fetch('/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ credentials: raw, workers: workers })
                });

                if (!resp.ok) {
                    const err = await resp.json().catch(() => ({}));
                    const errorMsg = err.error || 'Failed to start job';
                    throw new Error(errorMsg);
                }

                const { job_id, total } = await resp.json();
                currentJobId = job_id;
                totalCredentials = total;

                progressCard.style.display = 'block';
                progressText.textContent = `0 / ${total}`;
                progressBar.style.width = '0%';
                progressBar.textContent = '0%';
                currentStatus.textContent = `Processing 0 of ${total}...`;

                if (currentEventSource) currentEventSource.close();
                currentEventSource = new EventSource(`/stream/${job_id}`);

                currentEventSource.onmessage = (ev) => {
                    try {
                        const data = JSON.parse(ev.data);

                        if (data.type === 'progress') {
                            const pct = data.percentage || 0;
                            progressBar.style.width = pct + '%';
                            progressBar.textContent = pct + '%';
                            progressText.textContent = `${data.current} / ${data.total}`;
                            currentStatus.textContent = `✔ Processing ${data.current} of ${data.total}...`;
                            
                            // Email display
                            currentEmailEl.innerHTML = `<strong>Current:</strong> ${escapeHtml(data.email)}`;

                            // Update counters
                            checkedCount.textContent = data.current;
                            
                            if (data.status === 'correct') {
                                currentCorrect++;
                                correctCount.textContent = currentCorrect;
                                appendLog(`✅ CORRECT  →  ${data.email}`, 'correct');
                            } else {
                                currentIncorrect++;
                                incorrectCount.textContent = currentIncorrect;
                                appendLog(`❌ INCORRECT  →  ${data.email}`, 'incorrect');
                            }
                            
                            // Calculate speed
                            const elapsedSec = (Date.now() - startTime) / 1000;
                            const speed = (data.current / elapsedSec) * 60;
                            speedIndicator.textContent = speed.toFixed(1) + ' checks/min';
                            
                            // Calculate remaining time
                            const remainingSec = (data.total - data.current) / speed * 60;
                            timeRemaining.textContent = formatTime(remainingSec) + ' remaining';
                        }
                        else if (data.type === 'complete') {
                            currentEventSource.close();
                            currentEventSource = null;
                            currentJobId = null;
                            stopBtn.classList.add('d-none');

                            const cc = data.correct_count || 0;
                            const ic = data.incorrect_count || 0;
                            const cancelled = data.cancelled;
                            const totalTime = ((Date.now() - startTime) / 1000).toFixed(1);

                            if (cancelled) {
                                currentStatus.textContent = '🛑 Cancelled by user';
                                progressBar.classList.remove('bg-primary');
                                progressBar.classList.add('bg-warning');
                                appendLog(`🛑 Batch cancelled. ${cc} correct, ${ic} incorrect in ${totalTime}s`, 'warning');
                            } else {
                                currentStatus.textContent = '🏁 Completed successfully!';
                                progressBar.classList.remove('bg-primary');
                                progressBar.classList.add('bg-success');
                                appendLog(`🏁 Batch finished. ${cc} correct, ${ic} incorrect in ${totalTime}s (${speed.toFixed(1)} checks/min)`, 'info');
                                showSuccessNotification('Batch Complete!', `${cc} valid credentials found out of ${data.total}`);
                            }

                            // Show results
                            if (data.file_stats) {
                                renderResultsCards(data.file_stats);
                            }

                            setRunningState(false);
                        }
                        else if (data.type === 'error') {
                            currentEventSource.close();
                            appendLog('❌ Error: ' + data.message, 'error');
                            showErrorNotification('Error During Check', data.message || 'An error occurred');
                            setRunningState(false);
                            currentJobId = null;
                        }
                    } catch (parseErr) {
                        console.error('Parse error:', parseErr);
                    }
                };

                currentEventSource.onerror = () => {
                    if (currentEventSource) currentEventSource.close();
                    appendLog('⚠️ Connection lost. Check server status.', 'warning');
                    setRunningState(false);
                    currentJobId = null;
                };

            } catch (err) {
                appendLog('❌ Error: ' + err.message, 'error');
                showErrorNotification('Failed to Start Check', err.message);
                setRunningState(false);
            }
        }

        function showErrorNotification(title, message) {
            const notification = document.createElement('div');
            notification.className = 'error-box';
            notification.innerHTML = `<strong>${title}:</strong> ${message}`;
            logConsole.appendChild(notification);
            logConsole.scrollTop = logConsole.scrollHeight;
        }

        function showSuccessNotification(title, message) {
            const notification = document.createElement('div');
            notification.className = 'success-box';
            notification.innerHTML = `<strong>✔ ${title}</strong><br>${message}`;
            logConsole.appendChild(notification);
            logConsole.scrollTop = logConsole.scrollHeight;
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        async function stopCurrentBatch() {
            if (!currentJobId) return;
            stopBtn.disabled = true;
            appendLog('🛑 Sending stop request...', 'warning');

            try {
                const resp = await fetch(`/cancel/${currentJobId}`, { method: 'POST' });
                if (resp.ok) {
                    appendLog('✔ Stop signal sent', 'info');
                }
            } catch (e) {
                appendLog('❌ Failed to send stop signal', 'error');
            }
        }

        function clearAll() {
            credentialsTA.value = '';
            updateLineCount();
            logConsole.innerHTML = '<span class="log-info">💡 Ready. Paste your credentials and click Start.</span>';
            resetProgressUI();
            setRunningState(false);
            if (currentEventSource) {
                currentEventSource.close();
                currentEventSource = null;
            }
            currentJobId = null;
        }

        async function loadFromEmailList() {
            try {
                const r = await fetch('/load-email-list');
                if (!r.ok) throw new Error('File not found');
                const txt = await r.text();
                credentialsTA.value = txt;
                updateLineCount();
                appendLog(`📋 Loaded credentials from email_list.txt (${txt.split(String.fromCharCode(10)).length} lines)`, 'info');
            } catch (e) {
                appendLog('❌ Could not load email_list.txt from project folder', 'error');
                showErrorNotification('Load Error', 'Could not load email_list.txt. Make sure it exists in the project directory.');
            }
        }

        async function clearAllResultFiles() {
            if (!confirm('🗑️ Delete all three result files? This cannot be undone.')) return;

            try {
                const r = await fetch('/clear-results', { method: 'POST' });
                const data = await r.json();
                appendLog(`🗑️ Cleared result files: ${data.deleted.join(', ') || 'none'}`, 'info');
                noResultsState.classList.remove('d-none');
                resultsContent.classList.add('d-none');
            } catch (e) {
                appendLog('❌ Failed to clear result files', 'error');
            }
        }

        // === Wire everything ===
        startBtn.addEventListener('click', startCheck);
        stopBtn.addEventListener('click', stopCurrentBatch);
        clearBtn.addEventListener('click', clearAll);
        loadSampleBtn.addEventListener('click', loadFromEmailList);
        clearLogBtn.addEventListener('click', () => { logConsole.innerHTML = ''; });
        clearResultsBtn.addEventListener('click', clearAllResultFiles);

        downloadAllBtn.addEventListener('click', () => {
            window.location.href = '/download/all';
        });

        // Keyboard support
        credentialsTA.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                e.preventDefault();
                startCheck();
            }
        });

        // Live line counter on load
        updateLineCount();

        // Auto-load existing results
        (async function autoLoadExistingResults() {
            try {
                const stats = {};
                let hasAny = false;
                for (const fname of ['check_password.txt', 'success_cred.txt', 'wrong_cred.txt']) {
                    const s = await fetch('/results/' + fname, { method: 'HEAD' }).then(r => r.ok);
                    if (s) {
                        hasAny = true;
                        stats[fname] = { exists: true, size_human: '—', lines: '—' };
                    }
                }
                if (hasAny) {
                    noResultsState.classList.add('d-none');
                    resultsContent.classList.remove('d-none');
                }
            } catch(e) {}
        })();

        console.log('%c🔐 Google Credentials Checker loaded. Dark mode + improved UI ready!', 'color:#2563eb;font-weight:bold;');
    </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/start", methods=["POST"])
def start_job():
    """Accept credentials via JSON POST, create a job, clear the per-run log file."""
    payload = request.get_json(silent=True) or {}
    raw = payload.get("credentials", "")
    workers = int(payload.get("workers", 3))
    workers = max(1, min(10, workers))  # clamp 1-10
    lines = parse_credentials(raw)

    if not lines:
        logger.warning("Start request with no valid credentials")
        return jsonify({"error": "❌ No valid email:password lines found. Format: email@gmail.com:password"}), 400

    # Prevent concurrent batches
    active = [jid for jid, j in JOBS.items() if j.get("processed", 0) < j.get("total", 0)]
    if active:
        logger.warning(f"Concurrent batch attempt blocked. Active jobs: {len(active)}")
        return jsonify({"error": "⚠️ A batch is already running. Please wait or restart the server."}), 429

    job_id = uuid.uuid4().hex[:10]

    # Reset the detailed run log
    try:
        open("check_password.txt", "w", encoding="utf-8").close()
    except Exception as e:
        logger.error(f"Could not clear check_password.txt: {e}")

    JOBS[job_id] = {
        "lines": lines,
        "total": len(lines),
        "processed": 0,
        "workers": workers,
        "created": time.time(),
    }
    
    logger.info(f"Job {job_id} created with {len(lines)} credentials, {workers} workers")
    return jsonify({"job_id": job_id, "total": len(lines), "workers": workers})


@app.route("/stream/<job_id>")
def stream(job_id):
    """Server-Sent Events endpoint. Processes the batch in parallel and streams JSON events."""
    if job_id not in JOBS:
        def error_stream():
            yield f"data: {json.dumps({'type': 'error', 'message': '❌ Job not found or expired'})}\n\n"
        logger.warning(f"Stream request for non-existent job: {job_id}")
        return Response(error_stream(), mimetype="text/event-stream")

    job = JOBS[job_id]
    lines = job["lines"]
    total = job["total"]
    workers = job.get("workers", MAX_WORKERS)

    def event_stream():
        result_q = _queue.Queue()
        correct_count = 0
        incorrect_count = 0
        completed = 0
        cancelled = False

        def _run_one(idx, email, password):
            """Worker: runs in a thread pool thread."""
            if job_id in CANCELLED:
                result_q.put((idx, email, None))
                return
            try:
                status = check_password_via_browser(email, password, headless=True)
                result_q.put((idx, email, status))
            except Exception as e:
                logger.error(f"Error checking {email}: {e}")
                result_q.put((idx, email, "error"))

        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(_run_one, idx, email, password)
                    for idx, (email, password) in enumerate(lines, 1)
                ]

                while completed < total:
                    if job_id in CANCELLED:
                        cancelled = True
                        logger.info(f"Job {job_id} cancelled by user at {completed}/{total}")
                        break

                    try:
                        idx, email, status = result_q.get(timeout=1)
                    except _queue.Empty:
                        continue

                    if status is None:
                        completed += 1
                        cancelled = True
                        continue

                    completed += 1
                    job["processed"] = completed
                    percentage = int((completed / total) * 100) if total else 100

                    if status == "correct":
                        correct_count += 1
                    else:
                        incorrect_count += 1

                    payload = {
                        "type": "progress",
                        "current": completed,
                        "total": total,
                        "percentage": percentage,
                        "email": email,
                        "status": status,
                    }
                    yield f"data: {json.dumps(payload)}\n\n"

                    if cancelled:
                        break

            # Final complete event
            file_stats = {name: get_file_stats(name) for name in RESULT_FILES.keys()}
            final = {
                "type": "complete",
                "total": total,
                "correct_count": correct_count,
                "incorrect_count": incorrect_count,
                "cancelled": cancelled,
                "file_stats": file_stats,
            }
            yield f"data: {json.dumps(final)}\n\n"
            
            logger.info(f"Job {job_id} complete: {correct_count} correct, {incorrect_count} incorrect")

        except Exception as exc:
            logger.error(f"Job {job_id} exception: {exc}")
            yield f"data: {json.dumps({'type': 'error', 'message': f'❌ Server error: {str(exc)}'})}\n\n"
        finally:
            JOBS.pop(job_id, None)
            CANCELLED.discard(job_id)

    return Response(event_stream(), mimetype="text/event-stream")


@app.route("/results/<filename>")
def serve_results(filename):
    """Serve the generated result files as plain text (for preview in modal)."""
    allowed = set(RESULT_FILES.keys())
    if filename not in allowed:
        return "❌ Invalid file", 400

    if not os.path.isfile(filename):
        return f"❌ {filename} not found. Run a check first.", 404

    try:
        with open(filename, "r", encoding="utf-8") as f:
            content = f.read()
        return Response(content, mimetype="text/plain; charset=utf-8")
    except Exception as e:
        logger.error(f"Error reading {filename}: {e}")
        return f"❌ Error reading file: {str(e)}", 500


@app.route("/download/<filename>")
def download_file(filename):
    """Force real file download with correct filename."""
    allowed = set(RESULT_FILES.keys())
    if filename not in allowed:
        return "❌ Invalid file", 400

    if not os.path.isfile(filename):
        return f"❌ {filename} not found. Run a check first.", 404

    try:
        return send_file(
            filename,
            as_attachment=True,
            download_name=filename,
            mimetype="text/plain",
        )
    except Exception as e:
        logger.error(f"Error downloading {filename}: {e}")
        return f"❌ Download error: {str(e)}", 500


@app.route("/download/all")
def download_all():
    """Download all three result files as a single convenient ZIP."""
    mem_zip = create_results_zip()
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    try:
        return send_file(
            mem_zip,
            as_attachment=True,
            download_name=f"google-cred-check-results-{timestamp}.zip",
            mimetype="application/zip",
        )
    except Exception as e:
        logger.error(f"Error creating ZIP: {e}")
        return f"❌ ZIP creation error: {str(e)}", 500


@app.route("/cancel/<job_id>", methods=["POST"])
def cancel_job(job_id):
    """Allow the user to stop a running batch."""
    if job_id in JOBS:
        CANCELLED.add(job_id)
        logger.info(f"Cancellation requested for job {job_id}")
        return jsonify({"status": "cancelling", "job_id": job_id})
    return jsonify({"error": "❌ Job not found or already finished"}), 404


@app.route("/clear-results", methods=["POST"])
def clear_results():
    """Delete the three result files (user-friendly 'start fresh' action)."""
    deleted = []
    for fname in RESULT_FILES.keys():
        try:
            if os.path.isfile(fname):
                os.remove(fname)
                deleted.append(fname)
                logger.info(f"Deleted result file: {fname}")
        except Exception as e:
            logger.error(f"Could not delete {fname}: {e}")
    return jsonify({"deleted": deleted})


@app.route("/load-email-list")
def load_email_list():
    """Helper endpoint so the UI can load the example list without the user manually opening the file."""
    path = "email_list.txt"
    if not os.path.isfile(path):
        logger.warning("email_list.txt not found")
        return "❌ email_list.txt not found", 404
    try:
        with open(path, "r", encoding="utf-8") as f:
            useful = []
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    useful.append(line)
            return "\n".join(useful)
    except Exception as e:
        logger.error(f"Error reading email_list.txt: {e}")
        return f"❌ Error: {str(e)}", 500


@app.route("/health")
def health():
    return {"status": "ok", "jobs": len(JOBS), "cancelled": len(CANCELLED)}


if __name__ == "__main__":
    print("\n" + "=" * 70)
    print(" 🔐 Google Credential Checker - Headless Web UI")
    print("=" * 70)
    print("\n   ✅ Features:")
    print("      • Dark/Light Mode Toggle")
    print("      • Real-time Progress with Speed & Time Remaining")
    print("      • Clear Error Messages & Notifications")
    print("      • Live Log with Emoji Indicators")
    print("      • Parallel Workers (Configurable 1-10)")
    print("      • Download Results as ZIP")
    print("\n   🌐 Open in Browser: http://127.0.0.1:5000")
    print("   ⏹️  Headless Selenium (No browser windows)")
    print("   📁 Same file output as CLI (main.py)")
    print("\n" + "=" * 70 + "\n")
    
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
