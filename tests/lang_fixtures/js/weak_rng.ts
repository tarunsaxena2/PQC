import * as crypto from 'crypto';

export function weakToken(): string {
  return Math.random().toString(36).slice(2);
}
export function strongToken(): string {
  return crypto.randomBytes(16).toString('hex');   // safe: not reported
}
