import { startRegistration, startAuthentication } from '@simplewebauthn/browser';

const API_BASE = 'http://localhost:3000/api';

let currentUsername = '';

// DOM Elements
const loginForm = document.getElementById('loginForm');
const registerForm = document.getElementById('registerForm');
const loginStatus = document.getElementById('loginStatus');
const registerStatus = document.getElementById('registerStatus');
const riskDisplay = document.getElementById('riskDisplay');
const riskDetails = document.getElementById('riskDetails');

// Tab switching
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        
        btn.classList.add('active');
        document.getElementById(btn.dataset.tab).classList.add('active');
    });
});

// Registration
registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('regUsername').value;
    const displayName = document.getElementById('regDisplayName').value || username;
    
    if (!username) {
        showStatus('registerStatus', 'Please enter a username', 'error');
        return;
    }

    setLoading('registerBtn', true);
    showStatus('registerStatus', 'Creating passkey...', 'info');

    try {
        // Step 1: Get registration options from server
        const optionsResponse = await fetch(`${API_BASE}/auth/register/begin`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, displayName })
        });

        if (!optionsResponse.ok) {
            const error = await optionsResponse.json();
            throw new Error(error.error || 'Failed to get registration options');
        }

        const options = await optionsResponse.json();

        // Step 2: Start WebAuthn registration
        const attResp = await startRegistration(options);

        // Step 3: Send response to server
        const verifyResponse = await fetch(`${API_BASE}/auth/register/complete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username,
                response: attResp
            })
        });

        const verification = await verifyResponse.json();

        if (verification.verified) {
            showStatus('registerStatus', '✅ Passkey created successfully! You can now login.', 'success');
            document.getElementById('regUsername').value = '';
            document.getElementById('regDisplayName').value = '';
            
            // Switch to login tab
            document.querySelector('[data-tab="login"]').click();
        } else {
            showStatus('registerStatus', '❌ Registration failed', 'error');
        }
    } catch (error) {
        console.error('Registration error:', error);
        showStatus('registerStatus', `Error: ${error.message}`, 'error');
    } finally {
        setLoading('registerBtn', false);
    }
});

// Login
loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('loginUsername').value;
    currentUsername = username;

    if (!username) {
        showStatus('loginStatus', 'Please enter your username', 'error');
        return;
    }

    setLoading('loginBtn', true);
    showStatus('loginStatus', 'Authenticating with passkey...', 'info');
    hideRiskDisplay();

    try {
        // Step 1: Get authentication options
        const optionsResponse = await fetch(`${API_BASE}/auth/login/begin`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });

        if (!optionsResponse.ok) {
            const error = await optionsResponse.json();
            throw new Error(error.error || 'User not found');
        }

        const options = await optionsResponse.json();

        // Step 2: Start WebAuthn authentication
        const authResp = await startAuthentication(options);

        // Get risk context
        const riskContext = {
            location: 'Australia', // Simulate geolocation
            deviceInfo: navigator.userAgent,
            isNewDevice: false,
            userLocation: getStoredUserLocation(username)
        };

        // Step 3: Verify authentication with risk assessment
        const verifyResponse = await fetch(`${API_BASE}/auth/login/complete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username,
                response: authResp,
                riskContext
            })
        });

        const result = await verifyResponse.json();

        if (result.success) {
            showStatus('loginStatus', '✅ Login successful!', 'success');
            displayRiskAssessment(result.risk);
            
            // Store user location for future reference
            storeUserLocation(username, riskContext.location);
            
            // Handle step-up if needed
            if (result.risk.requiresStepUp) {
                showStepUpChallenge(result.risk);
            }
        } else {
            showStatus('loginStatus', '❌ Login failed', 'error');
        }
    } catch (error) {
        console.error('Login error:', error);
        showStatus('loginStatus', `Error: ${error.message}`, 'error');
    } finally {
        setLoading('loginBtn', false);
    }
});

// Risk Assessment Display
function displayRiskAssessment(risk) {
    riskDisplay.classList.remove('hidden');
    
    const levelColors = {
        'VERY_LOW': 'very-low',
        'LOW': 'low',
        'MEDIUM': 'medium',
        'HIGH': 'high'
    };

    let html = `
        <div class="risk-level ${levelColors[risk.level] || 'medium'}">
            Risk Level: ${risk.level} (Score: ${risk.score})
        </div>
        <div style="margin: 15px 0;">
            <strong>Risk Signals Analyzed:</strong>
        </div>
    `;

    if (risk.signals && risk.signals.length > 0) {
        risk.signals.forEach(signal => {
            html += `
                <div class="risk-signal">
                    <span>${signal.type.replace('_', ' ').toUpperCase()}</span>
                    <span class="signal-value">${signal.value}</span>
                    <span class="signal-score">${signal.weight} pts</span>
                </div>
            `;
        });
    }

    html += `
        <div style="margin-top: 15px; padding-top: 15px; border-top: 1px solid #eee; font-size: 14px; color: #666;">
            ${risk.requiresStepUp ? '⚠️ Additional verification required' : '✅ No additional verification needed'}
        </div>
    `;

    riskDetails.innerHTML = html;
}

function hideRiskDisplay() {
    riskDisplay.classList.add('hidden');
}

function showStepUpChallenge(risk) {
    const challengeHtml = `
        <div id="stepUpChallenge" class="step-up-challenge show">
            <p>⚠️ <strong>Step-Up Authentication Required</strong></p>
            <p style="font-size: 14px; margin-top: 5px;">${risk.level} risk detected. Please verify your identity.</p>
            <button class="step-up-btn" onclick="handleStepUp()">
                Verify with Biometric
            </button>
        </div>
    `;
    
    const existing = document.querySelector('.step-up-challenge');
    if (existing) existing.remove();
    
    riskDetails.insertAdjacentHTML('beforeend', challengeHtml);
}

// Step-up verification (simulated)
window.handleStepUp = function() {
    const challenge = document.getElementById('stepUpChallenge');
    if (challenge) {
        challenge.innerHTML = '✅ Biometric verification successful!';
        challenge.className = 'step-up-challenge show';
    }
};

// Utility Functions
function showStatus(elementId, message, type) {
    const el = document.getElementById(elementId);
    el.textContent = message;
    el.className = `status-message ${type}`;
}

function setLoading(btnId, isLoading) {
    const btn = document.getElementById(btnId);
    const text = btn.querySelector('.btn-text');
    const loader = btn.querySelector('.loading');
    
    btn.disabled = isLoading;
    if (text) text.classList.toggle('hidden', isLoading);
    if (loader) loader.classList.toggle('hidden', !isLoading);
}

function getStoredUserLocation(username) {
    const key = `user_location_${username}`;
    return localStorage.getItem(key) || 'Unknown';
}

function storeUserLocation(username, location) {
    const key = `user_location_${username}`;
    localStorage.setItem(key, location);
}

// Automatically switch to login if user has registered
async function checkExistingUser() {
    const username = document.getElementById('loginUsername').value;
    if (username) {
        try {
            const response = await fetch(`${API_BASE}/auth/login/begin`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });
            
            if (response.ok) {
                document.querySelector('[data-tab="login"]').click();
            }
        } catch (e) {
            // Silent fail
        }
    }
}

// Initial setup
console.log('🔐 Passkey Authentication System loaded');