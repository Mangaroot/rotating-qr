# rotating-qr

Short-lived signed codes for QR check-in, in JavaScript and TypeScript.

A phone creates a new code every 30 seconds, without an internet connection. Your scanner or server checks it with the phone's public key and accepts it once. Useful for tickets, visitor passes, parcel collection or anywhere a permanent QR code is too easy to copy.

> **Early version (0.x).** Extracted from a larger project that is still in development. It has not had an independent security audit, and the API may change.

## Install

Not on npm yet. Clone the repository and run:

```bash
npm ci
npm test
npm run example
```

## Use

**On the phone, once.** Create a key, store the secret part securely and register the public part with your server.

```js
import { generateDeviceKey } from 'rotating-qr';

const { secretKey, publicKey } = generateDeviceKey();
```

**On the phone, when showing the code.** Draw the text with any QR library and refresh it when it changes.

```js
import { createCode, msUntilNextCode } from 'rotating-qr';

const text = createCode({ scope: 'example.com/front-door', deviceId: 'phone-1', secretKey });
setTimeout(refresh, msUntilNextCode());
```

**On the scanner or server.**

```js
import { createVerifier } from 'rotating-qr';

const verifier = createVerifier({
  scope: 'example.com/front-door',
  getPublicKey: (deviceId) => findActiveDevice(deviceId)?.publicKey,
});

const result = await verifier.verify(scannedText);
// { ok: true, deviceId: 'phone-1' }
// { ok: false, reason: 'expired' }
```

Reasons: `malformed`, `unknown-device`, `bad-signature`, `expired`, `already-used`.

## Settings

| Setting | Default | Notes |
|---|---|---|
| `scope` | required | Names the system or place. A code made for one scope fails in another. Same on both sides. |
| `windowSeconds` | 30 | How often the code changes. Same on both sides. |
| `tolerance` | 1 | Windows accepted before and after the current one, for clock differences. |
| `replayStore` | memory | Remembers used codes. Provide a shared one if you run several servers or scanners. |

With the defaults, a code can be accepted for up to 90 seconds around its window if it has not been used.

A shared store has one method, `claim(key, expiresAt)`, which returns `true` only the first time. It must be atomic, for example a database insert with a unique key.

## What it does not do

- **It does not prove who is holding the phone.** Someone can send a fresh code to another person, who can use it before it expires. Compare a photo or ID when that matters.
- **It does not decide permissions.** `ok: true` means the code is genuine and fresh. Check separately whether that person may enter.
- **It does not store keys.** Use Keychain, Keystore or an equivalent.
- **Scanners that work offline separately cannot see each other's used codes.** The same code could be accepted once by each of them.
- **It needs roughly correct clocks** on both sides.

## React Native

`generateDeviceKey()` needs `crypto.getRandomValues`. If your runtime does not have it, pass 32 bytes from a secure generator, for example `generateDeviceKey(Crypto.getRandomBytes(32))` with `expo-crypto`. This package has not been tested on a physical phone yet.

## Code format

```
RQ1.<deviceId>.<window>.<signature>
```

`window` is the Unix time divided by `windowSeconds`, rounded down. The signature is Ed25519 in base64url, over these UTF-8 lines joined with `\n`: `RQ1`, scope, windowSeconds, deviceId, window. Signatures come from [@noble/curves](https://github.com/paulmillr/noble-curves).

## Contributing

Bug reports and ideas are welcome in Issues, in English or Polish. For security problems, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
