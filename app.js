// BOSCUrity PWA Application Logic

// Threat database
const threatDatabase = {
    malware: {
        domains: [
            'malware-site.com',
            'virus-distribution.net',
            'trojan-download.org',
            'crack-software.com',
            'free-minecraft-generator.com'
        ],
        patterns: [
            '.exe',
            '.scr',
            '.vbs',
            '.ps1',
            '.bat',
            '.zip',
            '.rar'
        ]
    },
    phishing: {
        domains: [
            'paypal-security.com',
            'bank-verify-now.net',
            'apple-id-verify.org',
            'google-account-help.com',
            'free-robux-generator.com',
            'free-vbucks.com'
        ],
        patterns: [
            'login',
            'signin',
            'verify',
            'password-reset',
            'free-robux',
            'free-vbucks'
        ]
    }
};

// User settings
let settings = {
    nightMode: false,
    gradeLevel: 'middle',
    blockingLevel: 'medium'
};

// Statistics
let stats = {
    blockedCount: 0,
    threatCount: 0,
    history: []
};

// Load saved settings
function loadSettings() {
    const saved = localStorage.getItem('boscurity-settings');
    if (saved) {
        settings = { ...settings, ...JSON.parse(saved) };
    }
    
    const savedStats = localStorage.getItem('boscurity-stats');
    if (savedStats) {
        stats = { ...stats, ...JSON.parse(savedStats) };
    }
    
    applySettings();
    updateStats();
}

// Save settings
function saveSettings() {
    localStorage.setItem('boscurity-settings', JSON.stringify(settings));
}

// Apply settings to UI
function applySettings() {
    document.getElementById('gradeLevel').value = settings.gradeLevel;
    document.getElementById('blockingLevel').value = settings.blockingLevel;
    
    if (settings.nightMode) {
        document.body.classList.add('night-mode');
        document.getElementById('nightModeToggle').textContent = '☀️';
    } else {
        document.body.classList.remove('night-mode');
        document.getElementById('nightModeToggle').textContent = '🌙';
    }
}

// Update statistics display
function updateStats() {
    document.getElementById('blockedCount').textContent = stats.blockedCount;
    document.getElementById('threatCount').textContent = stats.threatCount;
    localStorage.setItem('boscurity-stats', JSON.stringify(stats));
}

// Scan URL function
function scanURL(url) {
    try {
        const urlObj = new URL(url);
        const domain = urlObj.hostname;
        const path = urlObj.pathname;
        
        let threats = [];
        
        // Check malware domains
        if (threatDatabase.malware.domains.some(d => domain.includes(d))) {
            threats.push({
                type: 'malware',
                severity: 'high',
                reason: getThreatReason('malware', 'domain', settings.gradeLevel),
                details: getThreatDetails('malware', 'domain', settings.gradeLevel)
            });
        }
        
        // Check phishing domains
        if (threatDatabase.phishing.domains.some(d => domain.includes(d))) {
            threats.push({
                type: 'phishing',
                severity: 'high',
                reason: getThreatReason('phishing', 'domain', settings.gradeLevel),
                details: getThreatDetails('phishing', 'domain', settings.gradeLevel)
            });
        }
        
        // Check file extensions
        if (threatDatabase.malware.patterns.some(ext => path.includes(ext))) {
            threats.push({
                type: 'malware',
                severity: 'medium',
                reason: getThreatReason('malware', 'file', settings.gradeLevel),
                details: getThreatDetails('malware', 'file', settings.gradeLevel)
            });
        }
        
        // Check URL patterns
        if (threatDatabase.phishing.patterns.some(pattern => path.toLowerCase().includes(pattern))) {
            threats.push({
                type: 'phishing',
                severity: 'medium',
                reason: getThreatReason('phishing', 'url', settings.gradeLevel),
                details: getThreatDetails('phishing', 'url', settings.gradeLevel)
            });
        }
        
        // Update stats
        if (threats.length > 0) {
            stats.threatCount += threats.length;
            
            if (shouldBlock(threats)) {
                stats.blockedCount++;
                showBlockedPage(url, threats[0]);
            }
        }
        
        updateStats();
        displayResults(url, threats);
        
    } catch (error) {
        alert('Please enter a valid URL (include http:// or https://)');
    }
}

// Check if should block based on settings
function shouldBlock(threats) {
    if (settings.blockingLevel === 'high') return true;
    if (settings.blockingLevel === 'medium') {
        return threats.some(t => t.severity === 'high');
    }
    return false;
}

// Get threat reasons
function getThreatReason(type, context, gradeLevel) {
    const reasons = {
        malware: {
            domain: {
                elementary: "This website might harm your computer",
                middle: "Warning: This site could contain harmful software",
                high: "Malware distribution domain detected"
            },
            file: {
                elementary: "This file might be unsafe to download",
                middle: "Suspicious file - could contain viruses",
                high: "Potential malware file detected"
            }
        },
        phishing: {
            domain: {
                elementary: "This website might steal your passwords",
                middle: "Fake website alert - possible phishing",
                high: "Phishing domain detected"
            },
            url: {
                elementary: "Check if this is a real login page",
                middle: "Suspicious login page detected",
                high: "Potential credential harvesting"
            }
        }
    };
    
    return reasons[type]?.[context]?.[gradeLevel] || "Security threat detected";
}

// Get detailed explanations
function getThreatDetails(type, context, gradeLevel) {
    const details = {
        malware: {
            domain: {
                elementary: "This website is known to have viruses. Close this tab and tell a teacher or parent.",
                middle: "This site has been reported for distributing malware. It has been blocked to protect your device.",
                high: "Advanced threat detected. This domain appears in multiple malware databases."
            },
            file: {
                elementary: "This file might contain viruses. Only download files from websites you know are safe.",
                middle: "This file could contain malware. Always scan downloads with antivirus software.",
                high: "Executable file detected. Downloads are blocked in high-security mode."
            }
        },
        phishing: {
            domain: {
                elementary: "This website is pretending to be someone else. Don't enter any passwords.",
                middle: "This is a fake website designed to steal your login information.",
                high: "Phishing indicators detected. The domain mimics legitimate services."
            },
            url: {
                elementary: "This login page might be trying to trick you. Check with a teacher.",
                middle: "This URL contains words often used in scams. Be very careful.",
                high: "URL pattern analysis suggests social engineering attempts."
            }
        }
    };
    
    return details[type]?.[context]?.[gradeLevel] || "Security threat detected.";
}

// Display scan results
function displayResults(url, threats) {
    const statusCard = document.getElementById('statusCard');
    const threatsList = document.getElementById('threatsList');
    
    if (threats.length === 0) {
        statusCard.className = 'status-card safe';
        statusCard.querySelector('.status-icon').textContent = '✓';
        statusCard.querySelector('.status-title').textContent = 'URL is Safe';
        
        threatsList.innerHTML = `
            <p style="text-align: center; padding: 20px; color: #666;">
                No threats detected for this URL
            </p>
        `;
    } else {
        statusCard.className = 'status-card warning';
        statusCard.querySelector('.status-icon').textContent = '⚠';
        statusCard.querySelector('.status-title').textContent = 
            `${threats.length} Threat(s) Detected`;
        
        threatsList.innerHTML = '';
        threats.forEach((threat, index) => {
            threatsList.appendChild(createThreatElement(threat, index));
        });
    }
}

// Create threat element
function createThreatElement(threat, index) {
    const div = document.createElement('div');
    div.className = 'threat-item';
    
    const severityDot = threat.severity === 'high' ? '🔴' : 
                       (threat.severity === 'medium' ? '🟠' : '🟡');
    
    div.innerHTML = `
        <div class="threat-header">
            <span class="threat-type">
                ${severityDot} ${threat.type.toUpperCase()}
            </span>
            <span style="color: ${threat.severity === 'high' ? '#ff4757' : '#ffa502'}">
                ${threat.severity.toUpperCase()}
            </span>
        </div>
        <div style="margin-bottom: 10px;">${threat.reason}</div>
        <button class="why-button" onclick="toggleExplanation(${index})">
            <span>❓</span> Why is this a threat?
        </button>
        <div class="explanation-box" id="explanation-${index}">
            ${threat.details}
        </div>
    `;
    
    return div;
}

// Toggle explanation
window.toggleExplanation = function(index) {
    const explanation = document.getElementById(`explanation-${index}`);
    explanation.classList.toggle('show');
};

// Show blocked page
function showBlockedPage(url, threat) {
    // Store blocked info
    sessionStorage.setItem('blocked-url', url);
    sessionStorage.setItem('blocked-threat', JSON.stringify(threat));
    
    // Redirect to blocked page
    window.location.href = 'blocked.html';
}

// Daily tips
const dailyTips = {
    elementary: [
        "Never share your password with anyone except your parents",
        "If a website offers free game money, it's probably a trick",
        "Always ask a parent before downloading games",
        "Tell a teacher if you see something scary online"
    ],
    middle: [
        "Use different passwords for different accounts",
        "Check for the padlock icon (🔒) before typing passwords",
        "Enable two-factor authentication on your gaming accounts",
        "Never click links in emails asking for passwords"
    ],
    high: [
        "Use a password manager to create strong passwords",
        "Verify email senders before clicking links",
        "Be cautious of public WiFi",
        "Regularly check haveibeenpwned.com"
    ]
};

function showDailyTip() {
    const tips = dailyTips[settings.gradeLevel];
    const randomTip = tips[Math.floor(Math.random() * tips.length)];
    document.getElementById('dailyTip').innerHTML = 
        '💡 <strong>Daily Tip:</strong> ' + randomTip;
}

// Password checker
function checkPasswordStrength() {
    const password = prompt("Enter a password to check its strength:");
    if (!password) return;
    
    let strength = 0;
    let feedback = [];
    
    if (password.length >= 8) strength++;
    else feedback.push("Use at least 8 characters");
    
    if (/[A-Z]/.test(password)) strength++;
    else feedback.push("Add uppercase letters");
    
    if (/[a-z]/.test(password)) strength++;
    else feedback.push("Add lowercase letters");
    
    if (/[0-9]/.test(password)) strength++;
    else feedback.push("Add numbers");
    
    if (/[^A-Za-z0-9]/.test(password)) strength++;
    else feedback.push("Add special characters");
    
    let message = "";
    if (strength >= 4) {
        message = "✅ Strong password!";
    } else if (strength >= 2) {
        message = "⚠️ Medium strength\n\n" + feedback.join("\n");
    } else {
        message = "❌ Weak password\n\n" + feedback.join("\n");
    }
    
    alert(message);
}

// Safe sites list
function showSafeSites() {
    const tip = document.getElementById('dailyTip');
    tip.innerHTML = `
        <strong>📚 Safe Educational Sites:</strong><br><br>
        • Khan Academy - khanacademy.org<br>
        • National Geographic Kids - kids.nationalgeographic.com<br>
        • Scratch - scratch.mit.edu<br>
        • Duolingo - duolingo.com<br>
        • PBS Kids - pbskids.org<br>
        • NASA Kids - nasa.gov/kids<br>
    `;
}

// Blocked history
function showBlockedHistory() {
    const history = stats.history || [];
    const tip = document.getElementById('dailyTip');
    
    if (history.length === 0) {
        tip.innerHTML = '<strong>No sites have been blocked yet. Good job staying safe!</strong>';
        return;
    }
    
    let html = '<strong>Recently Blocked Sites:</strong><br><br>';
    history.slice(-5).reverse().forEach(url => {
        html += `🚫 ${url}<br>`;
    });
    
    tip.innerHTML = html;
}

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadSettings();
    showDailyTip();
    
    // Event listeners
    document.getElementById('nightModeToggle').addEventListener('click', () => {
        settings.nightMode = !settings.nightMode;
        applySettings();
        saveSettings();
    });
    
    document.getElementById('gradeLevel').addEventListener('change', (e) => {
        settings.gradeLevel = e.target.value;
        saveSettings();
        showDailyTip();
    });
    
    document.getElementById('blockingLevel').addEventListener('change', (e) => {
        settings.blockingLevel = e.target.value;
        saveSettings();
    });
    
    document.getElementById('scanUrlBtn').addEventListener('click', () => {
        const url = document.getElementById('urlInput').value;
        if (url) {
            scanURL(url);
        } else {
            alert('Please enter a URL to scan');
        }
    });
    
    document.getElementById('urlInput').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            document.getElementById('scanUrlBtn').click();
        }
    });
    
    document.getElementById('checkPassword').addEventListener('click', checkPasswordStrength);
    document.getElementById('safeSites').addEventListener('click', showSafeSites);
    document.getElementById('blockedHistory').addEventListener('click', showBlockedHistory);
});

// Handle offline detection
window.addEventListener('online', () => {
    console.log('Back online');
});

window.addEventListener('offline', () => {
    console.log('Offline mode');
});