const crypto = require('crypto');

function legacy(key, buf) {
  return crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);
}
function modern(key, buf) {
  return crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, buf);
}
module.exports = { legacy, modern };
