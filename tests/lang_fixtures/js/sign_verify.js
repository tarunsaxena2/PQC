const crypto = require('crypto');

function sign(data, key) {
  const s = crypto.createSign('RSA-SHA256');
  s.update(data);
  return s.sign(key);
}
function verify(data, key, sig) {
  const v = crypto.createVerify('RSA-SHA256');
  v.update(data);
  return v.verify(key, sig);
}
module.exports = { sign, verify };
