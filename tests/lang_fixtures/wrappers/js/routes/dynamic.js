const name = process.env.HELPER;
const m = require(name);

module.exports = { go: (p) => m.hashPassword(p) };
