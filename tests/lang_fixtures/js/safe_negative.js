// Negative fixture: RSA, md5 and createCipheriv are only mentioned in text.
const note = 'We do not call crypto.createHash("md5") or generateKeyPairSync here';
const rsaCount = 3;
function aesLikeName(keyPairs) {
  return keyPairs + rsaCount;
}
module.exports = { aesLikeName, note };
const padding = 'RSA_NO_PADDING';
const mode = 'aes-128-ecb';
const zeros = Buffer.alloc(16);
const weak = 1024;
