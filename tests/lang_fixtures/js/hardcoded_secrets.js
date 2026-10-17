const crypto = require('crypto');

const KEY = 'abcdefghijklmnopqrstuvwxyz012345';

const a = crypto.createCipheriv('aes-256-cbc', 'abcdefghijklmnopqrstuvwxyz012345', 'abcdefghijklmnop');
const b = crypto.createCipheriv('aes-128-cbc', Buffer.from('0123456789abcdef'), Buffer.alloc(16));
const c = crypto.createCipheriv('aes-256-gcm', KEY, crypto.randomBytes(12));
const d = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));
const e = crypto.createCipheriv('aes-128-ecb', key, null);

function make(key, iv) {
  return crypto.createDecipheriv('aes-256-cbc', key, iv);
}

module.exports = { a, b, c, d, e, make };
