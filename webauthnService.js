const {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse
} = require('@simplewebauthn/server');
const { v4: uuidv4 } = require('uuid');
const db = require('../utils/db');

class WebAuthnService {
    generateChallenge() {
        return uuidv4();
    }

    async generateRegistrationOptions(username, displayName) {
        const user = await this.getUserByUsername(username);
        if (user) {
            throw new Error('Username already exists');
        }

        const options = await generateRegistrationOptions({
            rpName: 'Passkey Authentication',
            rpID: 'localhost',
            userID: uuidv4(),
            userName: username,
            userDisplayName: displayName || username,
            attestationType: 'none',
            authenticatorSelection: {
                residentKey: 'preferred',
                userVerification: 'preferred',
            },
        });

        return options;
    }

    async verifyRegistration(response, username) {
        const verification = await verifyRegistrationResponse({
            response,
            expectedChallenge: response.challenge,
            expectedOrigin: 'http://localhost:3001',
            expectedRPID: 'localhost',
        });

        if (verification.verified) {
            const { credentialPublicKey, credentialID } = verification.registrationInfo;

            // Store user in database
            return new Promise((resolve, reject) => {
                db.run(
                    `INSERT INTO users (id, username, public_key, credential_id) VALUES (?, ?, ?, ?)`,
                    [uuidv4(), username, Buffer.from(credentialPublicKey).toString('base64'), credentialID],
                    function (err) {
                        if (err) reject(err);
                        resolve({ verified: true, userId: this.lastID });
                    }
                );
            });
        }

        return { verified: false };
    }

    async generateAuthenticationOptions(username) {
        const user = await this.getUserByUsername(username);
        if (!user) {
            throw new Error('User not found');
        }

        const options = await generateAuthenticationOptions({
            rpID: 'localhost',
            allowCredentials: [{
                id: user.credential_id,
                type: 'public-key',
            }],
            userVerification: 'preferred',
        });

        return options;
    }

    async verifyAuthentication(response, username) {
        const user = await this.getUserByUsername(username);
        if (!user) {
            throw new Error('User not found');
        }

        const verification = await verifyAuthenticationResponse({
            response,
            expectedChallenge: response.challenge,
            expectedOrigin: 'http://localhost:3001',
            expectedRPID: 'localhost',
            authenticator: {
                credentialPublicKey: Buffer.from(user.public_key, 'base64'),
                credentialID: user.credential_id,
            },
        });

        return verification;
    }

    getUserByUsername(username) {
        return new Promise((resolve, reject) => {
            db.get(`SELECT * FROM users WHERE username = ?`, [username], (err, row) => {
                if (err) reject(err);
                resolve(row);
            });
        });
    }
}

module.exports = new WebAuthnService();