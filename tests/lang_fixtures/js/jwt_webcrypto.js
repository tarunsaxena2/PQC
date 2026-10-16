const jwt = require('jsonwebtoken');

const t1 = jwt.sign(payload, rsaKey, { algorithm: 'RS256' });
const t2 = jwt.sign(payload, ecKey, { algorithm: 'ES256' });

async function gen() {
  return crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
}
async function genEc() {
  return crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}
module.exports = { t1, t2, gen, genEc };
