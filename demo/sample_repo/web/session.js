// Demo file for the scanner: browser session helpers.
const crypto = require('crypto');

const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function etag(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

function seal(data, key, iv) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

module.exports = { privateKey, etag, seal };
