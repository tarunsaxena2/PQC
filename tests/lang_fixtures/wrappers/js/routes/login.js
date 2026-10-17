const { hashPassword } = require('../utils/crypto');

function login(p) {
  return hashPassword(p);
}

function signup(p) {
  return hashPassword(p) + hashPassword(p + 'x');
}

module.exports = { login, signup };
