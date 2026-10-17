import { hashPassword as hp } from '../utils/crypto.js';

export function check(x) {
  return hp(x);
}
