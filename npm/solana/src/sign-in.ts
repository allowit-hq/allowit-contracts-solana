/**
 * The server's sign-in message. An owner proves control of an account with a signature of this text. A signature of
 * another text could stand for something else, so the sign-in element signs the whole text or nothing.
 */
import {address} from './message.js';

const STATEMENT = 'Sign in to AllowIt. This does not authorize spending or move funds.';
/**
 * The longest time that a sign-in message is valid, and how far its issue time may be after this clock. The server
 * issues a message at its own time: a browser clock that is up to five minutes behind the server still signs in.
 */
const LIFETIME_MS = 300_000, SKEW_MS = 300_000;

/** The time of a `YYYY-MM-DDTHH:MM:SSZ` text in milliseconds, or null for any other text. */
function timestamp(value: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString().replace('.000Z', 'Z') === value ? time : null;
}

/**
 * The issue and expiry times of `message` when it is, in whole, the server's sign-in message of `account` for the site
 * of `origin`: the site's host, the account, the sign-in statement, the origin, version 1, a nonce of 64 lowercase
 * hexadecimal digits and the two times, with no other text. Null for any other text, and for an `account` that is no
 * account address.
 */
export function signInTimes(message: string, account: string, origin: string): {issuedAt: number; expiresAt: number} | null {
  let site: URL;
  try {site = new URL(origin);} catch {return null;}
  if (site.origin !== origin || !['http:', 'https:'].includes(site.protocol) || address(account) === null) return null;
  const opening = `${site.host} wants you to sign in with your wallet account:\n${account}\n\n${STATEMENT}\n\nURI: ${origin}\nVersion: 1\nNonce: `;
  if (typeof message !== 'string' || !message.startsWith(opening)) return null;
  const rest = /^[0-9a-f]{64}\nIssued At: ([^\n]*)\nExpiration Time: ([^\n]*)$/.exec(message.slice(opening.length));
  if (!rest) return null;
  const issuedAt = timestamp(rest[1]), expiresAt = timestamp(rest[2]);
  return issuedAt === null || expiresAt === null ? null : {issuedAt, expiresAt};
}

/**
 * The account that `message` signs in when it is the server's whole sign-in message for the site of `origin`, of the
 * account address that its second line names, and `now` is inside its time: issued no later than five minutes after
 * `now`, not expired, and valid for five minutes at most. Null for any other text. The check needs no wallet, so it
 * runs before the wallet opens; the caller runs it again when the wallet has connected and holds the wallet's account
 * to the answer.
 */
export function signInAccount(message: string, origin: string, now: number): string | null {
  if (typeof message !== 'string') return null;
  const account = message.split('\n', 2)[1] ?? '';
  const times = account ? signInTimes(message, account, origin) : null;
  return times !== null && times.issuedAt <= now + SKEW_MS && times.expiresAt > now && times.expiresAt > times.issuedAt && times.expiresAt - times.issuedAt <= LIFETIME_MS ? account : null;
}
