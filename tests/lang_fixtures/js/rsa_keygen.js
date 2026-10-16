const crypto = require('crypto');

// Vulnerable: 1024-bit RSA
const weak = crypto.generateKeyPairSync('rsa', {
  modulusLength: 1024,
});

// Bigger, still quantum-vulnerable
const strong = crypto.generateKeyPairSync('rsa', {
  modulusLength: 4096,
});
module.exports = { weak, strong };
