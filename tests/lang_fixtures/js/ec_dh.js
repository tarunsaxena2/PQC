const crypto = require('crypto');

const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
const dh = crypto.createDiffieHellman(2048);
const ecdh = crypto.createECDH('prime256v1');
module.exports = { ec, dh, ecdh };
