/**
 * The issue and expiry times of `message` when it is, in whole, the server's sign-in message of `account` for the site
 * of `origin`: the site's host, the account, the sign-in statement, the origin, version 1, a nonce of 64 hexadecimal
 * digits and the two times, with no other text. Null for any other text.
 */
export declare function signInTimes(message: string, account: string, origin: string): {
    issuedAt: number;
    expiresAt: number;
} | null;
/**
 * The account that `message` signs in when it is the server's whole sign-in message for the site of `origin`, of the
 * account that its second line names, and `now` is inside its time: issued by now, not expired, and valid for five
 * minutes at most. Null for any other text. The check needs no wallet, so it runs before the wallet opens; the caller
 * then holds the wallet's account to the answer.
 */
export declare function signInAccount(message: string, origin: string, now: number): string | null;
