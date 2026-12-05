/**
 * The issue and expiry times of `message` when it is, in whole, the server's sign-in message of `account` for the site
 * of `origin`: the site's host, the account, the sign-in statement, the origin, version 1, a nonce of 64 lowercase
 * hexadecimal digits and the two times, with no other text. Null for any other text, and for an `account` that is no
 * account address.
 */
export declare function signInTimes(message: string, account: string, origin: string): {
    issuedAt: number;
    expiresAt: number;
} | null;
/**
 * The account that `message` signs in when it is the server's whole sign-in message for the site of `origin`, of the
 * account address that its second line names, and `now` is inside its time: issued no later than five minutes after
 * `now`, not expired, and valid for five minutes at most. Null for any other text. The check needs no wallet, so it
 * runs before the wallet opens; the caller runs it again when the wallet has connected and holds the wallet's account
 * to the answer.
 */
export declare function signInAccount(message: string, origin: string, now: number): string | null;
