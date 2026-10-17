const helpers = require('../utils/crypto');

function boot(p) {
  const k = helpers.makeKey();
  return [k, helpers.hashPassword(p)];
}

module.exports = { boot };
