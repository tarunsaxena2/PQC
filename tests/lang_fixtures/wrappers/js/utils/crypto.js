const crypto = require('crypto');

function hashPassword(p) {
  return crypto.createHash('md5').update(p).digest('hex');
}

const makeKey = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function rehash(p) {
  return hashPassword(p);
}

module.exports = { hashPassword, makeKey, rehash };
