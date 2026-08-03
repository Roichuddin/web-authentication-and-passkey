const db = require('../utils/db');

class RiskService {
    constructor() {
        // Risk thresholds
        this.thresholds = {
            LOW: 30,
            MEDIUM: 60,
            HIGH: 80
        };
    }

    async assessRisk(loginData) {
        let riskScore = 0;
        const riskSignals = [];

        // 1. IP Reputation Check
        const ipRisk = await this.checkIPReputation(loginData.ipAddress);
        riskScore += ipRisk.score;
        riskSignals.push(ipRisk.signal);

        // 2. GeoLocation Analysis
        const geoRisk = this.checkGeoLocation(loginData);
        riskScore += geoRisk.score;
        riskSignals.push(geoRisk.signal);

        // 3. Device Fingerprinting
        const deviceRisk = this.checkDeviceFingerprint(loginData);
        riskScore += deviceRisk.score;
        riskSignals.push(deviceRisk.signal);

        // 4. Failed Login Attempts
        const failedLoginRisk = await this.checkFailedLogins(loginData.username);
        riskScore += failedLoginRisk.score;
        riskSignals.push(failedLoginRisk.signal);

        // 5. Impossible Travel
        const travelRisk = await this.checkImpossibleTravel(loginData);
        riskScore += travelRisk.score;
        riskSignals.push(travelRisk.signal);

        // Calculate final risk level
        const riskLevel = this.getRiskLevel(riskScore);

        // Log the risk assessment
        await this.logRiskAssessment(loginData, riskScore, riskLevel, riskSignals);

        return {
            score: riskScore,
            level: riskLevel,
            signals: riskSignals,
            requiresStepUp: riskLevel === 'MEDIUM' || riskLevel === 'HIGH',
            requiresBlock: riskLevel === 'HIGH'
        };
    }

    async checkIPReputation(ip) {
        // In production, use an IP reputation service
        const isSuspicious = ip.startsWith('192.') || ip.startsWith('10.');
        return {
            score: isSuspicious ? 20 : 0,
            signal: {
                type: 'ip_reputation',
                value: isSuspicious ? 'suspicious' : 'normal',
                weight: 20
            }
        };
    }

    checkGeoLocation(loginData) {
        // In production, use GeoIP database
        const currentLocation = loginData.location || 'Unknown';
        const userLocation = loginData.userLocation || 'Unknown';

        if (currentLocation !== userLocation && userLocation !== 'Unknown') {
            return {
                score: 25,
                signal: {
                    type: 'geo_location',
                    value: 'mismatch',
                    weight: 25
                }
            };
        }

        return {
            score: 0,
            signal: {
                type: 'geo_location',
                value: 'match',
                weight: 0
            }
        };
    }

    checkDeviceFingerprint(loginData) {
        // In production, implement proper device fingerprinting
        if (loginData.isNewDevice) {
            return {
                score: 15,
                signal: {
                    type: 'device_fingerprint',
                    value: 'new_device',
                    weight: 15
                }
            };
        }

        return {
            score: 0,
            signal: {
                type: 'device_fingerprint',
                value: 'known_device',
                weight: 0
            }
        };
    }

    async checkFailedLogins(username) {
        return new Promise((resolve) => {
            db.get(
                `SELECT COUNT(*) as count FROM risk_logs WHERE user_id = ? AND action_taken = 'failed' AND created_at > datetime('now', '-15 minutes')`,
                [username],
                (err, row) => {
                    if (err) {
                        resolve({
                            score: 0,
                            signal: {
                                type: 'failed_logins',
                                value: 'unknown',
                                weight: 0
                            }
                        });
                        return;
                    }

                    const count = row?.count || 0;
                    const score = Math.min(count * 5, 25);

                    resolve({
                        score: score,
                        signal: {
                            type: 'failed_logins',
                            value: count,
                            weight: 5,
                            score: score
                        }
                    });
                }
            );
        });
    }

    async checkImpossibleTravel(loginData) {
        // Check if user logged in from different location within short time
        return new Promise((resolve) => {
            db.get(
                `SELECT location, created_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1`,
                [loginData.username],
                (err, row) => {
                    if (err || !row) {
                        resolve({
                            score: 0,
                            signal: {
                                type: 'impossible_travel',
                                value: 'no_previous',
                                weight: 0
                            }
                        });
                        return;
                    }

                    // Simple check: if locations differ, add risk
                    if (row.location && loginData.location && row.location !== loginData.location) {
                        resolve({
                            score: 30,
                            signal: {
                                type: 'impossible_travel',
                                value: 'location_changed',
                                weight: 30
                            }
                        });
                    } else {
                        resolve({
                            score: 0,
                            signal: {
                                type: 'impossible_travel',
                                value: 'same_location',
                                weight: 0
                            }
                        });
                    }
                }
            );
        });
    }

    getRiskLevel(score) {
        if (score >= this.thresholds.HIGH) return 'HIGH';
        if (score >= this.thresholds.MEDIUM) return 'MEDIUM';
        if (score >= this.thresholds.LOW) return 'LOW';
        return 'VERY_LOW';
    }

    async logRiskAssessment(loginData, score, level, signals) {
        return new Promise((resolve) => {
            db.run(
                `INSERT INTO risk_logs (user_id, session_id, ip_address, geo_location, device_info, risk_score, action_taken) 
                 VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [
                    loginData.username || 'unknown',
                    loginData.sessionId || 'unknown',
                    loginData.ipAddress || 'unknown',
                    loginData.location || 'unknown',
                    loginData.deviceInfo || 'unknown',
                    score,
                    level
                ],
                (err) => {
                    resolve();
                }
            );
        });
    }

    async getRecentSessions(username) {
        return new Promise((resolve, reject) => {
            db.all(
                `SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 10`,
                [username],
                (err, rows) => {
                    if (err) reject(err);
                    resolve(rows || []);
                }
            );
        });
    }

    async logAction(action, username, details) {
        return new Promise((resolve) => {
            db.run(
                `INSERT INTO risk_logs (user_id, action_taken, device_info) VALUES (?, ?, ?)`,
                [username, action, JSON.stringify(details)],
                (err) => {
                    resolve();
                }
            );
        });
    }
}

module.exports = new RiskService();