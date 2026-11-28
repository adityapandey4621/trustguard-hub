// TruCheck Popup — Displays unified URL + DOM Trust Score and exact point calculation

const FACTOR_ROWS = [
    ['protocol', 'protocolStatus', 'protocolImpact'],
    ['domainAge', 'domainAgeStatus', 'domainAgeImpact'],
    ['typosquatting', 'typosquattingStatus', 'typosquattingImpact'],
    ['urlSpoofing', 'urlSpoofingStatus', 'urlSpoofingImpact'],
    ['tld', 'tldStatus', 'tldImpact'],
    ['urlEntropy', 'urlEntropyStatus', 'urlEntropyImpact'],
    ['sensitiveInput', 'sensitiveInputStatus', 'sensitiveInputImpact'],
    ['brandMismatch', 'brandMismatchStatus', 'brandMismatchImpact'],
    ['urgencyKeywords', 'urgencyKeywordsStatus', 'urgencyKeywordsImpact'],
    ['pageIntegrity', 'pageIntegrityStatus', 'pageIntegrityImpact']
];

document.addEventListener('DOMContentLoaded', () => {
    requestActiveTabAnalysis('GET_ANALYSIS');
    loadScanStats();

    const scanBtn = document.getElementById('scanBtn');
    if (scanBtn) {
        scanBtn.addEventListener('click', () => {
            setCheckingState();
            replayRowCascade();
            requestActiveTabAnalysis('RESCAN_PAGE');
        });
    }

    const dashboardBtn = document.getElementById('dashboardBtn');
    if (dashboardBtn) {
        dashboardBtn.addEventListener('click', () => {
            chrome.runtime.openOptionsPage();
        });
    }
});

async function loadScanStats() {
    try {
        const res = await chrome.storage.local.get(['trucheck_scan_stats']);
        const stats = res.trucheck_scan_stats;
        const el = document.getElementById('scanStats');
        if (el && stats) {
            el.innerText = `Scanned: ${stats.totalScans} pages · Flagged: ${stats.threatsFlagged}`;
        }
    } catch {
        // Ignore storage errors
    }
}

async function requestActiveTabAnalysis(action) {
    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id || !tab.url) return;

        if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://')) {
            renderSystemPage(tab.url);
            return;
        }

        let response = await sendMessageToTab(tab.id, { action });

        if (!response || !response.success) {
            await chrome.scripting.executeScript({
                target: { tabId: tab.id },
                files: ['content.js']
            });
            response = await sendMessageToTab(tab.id, { action: 'GET_ANALYSIS' });
        }

        if (response && response.success && response.analysis) {
            renderAnalysis(response.analysis);
        } else {
            renderUnavailable();
        }
    } catch (error) {
        console.error('TruCheck Popup Error:', error);
        renderUnavailable();
    }
}

function sendMessageToTab(tabId, message) {
    return new Promise((resolve) => {
        chrome.tabs.sendMessage(tabId, message, (response) => {
            if (chrome.runtime.lastError) {
                resolve(null);
            } else {
                resolve(response);
            }
        });
    });
}

function setCheckingState() {
    for (const [, statusId, impactId] of FACTOR_ROWS) {
        const statusEl = document.getElementById(statusId);
        const impactEl = document.getElementById(impactId);
        if (statusEl) {
            statusEl.innerText = 'Checking...';
            statusEl.className = 'value';
        }
        if (impactEl) {
            impactEl.innerText = '--';
            impactEl.className = 'impact-pill';
        }
    }
}

function renderAnalysis(analysis) {
    const c = analysis.checks;
    let totalPenalty = 0;

    for (const [key, statusId, impactId] of FACTOR_ROWS) {
        const check = c[key];
        setRow(statusId, impactId, check);
        if (check && typeof check.impact === 'number' && check.impact < 0) {
            totalPenalty += Math.abs(check.impact);
        }
    }

    const domainEl = document.getElementById('currentDomain');
    if (domainEl) {
        domainEl.innerText = analysis.hostname || analysis.rootDomain;
    }

    const formulaEl = document.getElementById('scoreFormula');
    if (formulaEl) {
        formulaEl.innerText = `Base 100 − ${totalPenalty} pts = ${analysis.trustScore}/100`;
    }

    updateScoreUI(analysis.trustScore, analysis.isWhitelisted);
    loadScanStats();
}

function setRow(statusId, impactId, statusObj) {
    const statusEl = document.getElementById(statusId);
    const impactEl = document.getElementById(impactId);
    if (!statusObj) return;

    if (statusEl) {
        statusEl.innerText = statusObj.label;
        statusEl.className = `value ${statusObj.level}`;
    }

    if (impactEl) {
        const impact = typeof statusObj.impact === 'number' ? statusObj.impact : 0;
        impactEl.innerText = impact === 0 ? '0' : `${impact}`;
        if (impact === 0) {
            impactEl.className = 'impact-pill neutral';
        } else if (impact <= -20) {
            impactEl.className = 'impact-pill danger';
        } else {
            impactEl.className = 'impact-pill warning';
        }
    }
}

let scoreAnimFrame = null;
let currentDisplayedScore = 0;

function replayRowCascade() {
    const items = document.querySelectorAll('.analysis-list .item');
    items.forEach((item) => {
        item.style.animation = 'none';
        // Force reflow once so CSS animation replays cleanly
        void item.offsetWidth;
        item.style.animation = '';
    });
}

function animateScoreAndRing(scoreEl, ringEl, targetScore) {
    if (scoreAnimFrame) cancelAnimationFrame(scoreAnimFrame);
    const fromScore = currentDisplayedScore;
    const circumference = 263.89;
    const duration = 680;
    const startTime = performance.now();

    function step(now) {
        const elapsed = Math.min(1, (now - startTime) / duration);
        // Quartic ease-out for silky native-refresh-rate deceleration
        const eased = 1 - Math.pow(1 - elapsed, 4);
        const val = fromScore + (targetScore - fromScore) * eased;
        currentDisplayedScore = val;

        scoreEl.innerText = Math.round(val);
        if (ringEl) {
            const clamped = Math.max(0, Math.min(100, val));
            ringEl.style.strokeDashoffset = `${circumference - (circumference * clamped) / 100}`;
        }

        if (elapsed < 1) {
            scoreAnimFrame = requestAnimationFrame(step);
        } else {
            currentDisplayedScore = targetScore;
            scoreEl.innerText = targetScore;
            if (ringEl) {
                ringEl.style.strokeDashoffset = `${circumference - (circumference * Math.max(0, Math.min(100, targetScore))) / 100}`;
            }
        }
    }
    scoreAnimFrame = requestAnimationFrame(step);
}

function updateScoreUI(score, isWhitelisted) {
    const scoreText = document.getElementById('trustScore');
    const statusBadge = document.getElementById('globalStatus');
    const ringProgress = document.getElementById('scoreRingProgress');
    const ringGlow = document.getElementById('ringGlowBackdrop');
    const ambientGlow = document.getElementById('heroAmbientGlow');

    animateScoreAndRing(scoreText, ringProgress, score);

    const setTheme = (textColor, strokeColor, glowRgba, badgeBg, badgeText) => {
        scoreText.style.color = textColor;
        if (ringProgress) ringProgress.style.stroke = strokeColor;
        if (ringGlow) ringGlow.style.background = `radial-gradient(circle, ${glowRgba} 0%, transparent 72%)`;
        if (ambientGlow) ambientGlow.style.background = `radial-gradient(circle, ${glowRgba} 0%, transparent 70%)`;
        statusBadge.style.backgroundColor = badgeBg;
        statusBadge.style.color = textColor;
        statusBadge.innerText = badgeText;
    };

    if (isWhitelisted) {
        setTheme('#34d399', '#10b981', 'rgba(16, 185, 129, 0.24)', 'rgba(16, 185, 129, 0.16)', 'TRUSTED');
        return;
    }

    if (score < 30) {
        setTheme('#fb7185', '#f43f5e', 'rgba(244, 63, 94, 0.28)', 'rgba(244, 63, 94, 0.18)', 'EXTREME RISK');
    } else if (score < 55) {
        setTheme('#fb7185', '#f43f5e', 'rgba(244, 63, 94, 0.24)', 'rgba(244, 63, 94, 0.16)', 'HIGH RISK');
    } else if (score < 75) {
        setTheme('#fbbf24', '#f59e0b', 'rgba(245, 158, 11, 0.24)', 'rgba(245, 158, 11, 0.16)', 'MODERATE RISK');
    } else {
        setTheme('#34d399', '#10b981', 'rgba(16, 185, 129, 0.24)', 'rgba(16, 185, 129, 0.16)', 'SAFE');
    }
}

function renderSystemPage(url) {
    const scoreText = document.getElementById('trustScore');
    const statusBadge = document.getElementById('globalStatus');
    const domainEl = document.getElementById('currentDomain');
    const formulaEl = document.getElementById('scoreFormula');

    scoreText.innerText = '--';
    scoreText.style.color = '#94a3b8';
    statusBadge.style.backgroundColor = 'rgba(148, 163, 184, 0.2)';
    statusBadge.style.color = '#94a3b8';
    statusBadge.innerText = url.startsWith('chrome://') ? 'BROWSER PAGE' : 'LOCAL PAGE';
    if (domainEl) domainEl.innerText = url.split('/')[2] || 'System Page';
    if (formulaEl) formulaEl.innerText = 'Browser internal page (not scanned)';

    for (const [, statusId, impactId] of FACTOR_ROWS) {
        const statusEl = document.getElementById(statusId);
        const impactEl = document.getElementById(impactId);
        if (statusEl) {
            statusEl.innerText = 'N/A';
            statusEl.className = 'value';
        }
        if (impactEl) {
            impactEl.innerText = '--';
            impactEl.className = 'impact-pill';
        }
    }
}

function renderUnavailable() {
    const statusBadge = document.getElementById('globalStatus');
    statusBadge.innerText = 'RELOAD TAB';
    statusBadge.style.color = '#fbbf24';
}
