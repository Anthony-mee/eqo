const admin = require('firebase-admin');

// Initialize Firebase Admin with your service account
// Download service account key from Firebase Console > Project Settings > Service Accounts
const serviceAccount = require('./serviceAccountKey.json'); // You need to download this

admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
});

module.exports = admin;
