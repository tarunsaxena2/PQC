const crypto = require('crypto');

const a = crypto.createHash('md5');
const b = crypto.createHash('sha1');
const c = crypto.createHash('sha256');
const d = crypto.createCipheriv('aes-128-ecb', key, null);
const e = crypto.createCipheriv('aes-256-gcm', key, iv);
module.exports = { a, b, c, d, e };
