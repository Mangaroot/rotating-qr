import { ed25519 } from '@noble/curves/ed25519.js';

import { decode, encode } from './base64url.js';

const VERSION = 'RQ1';
const DEVICE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const WINDOW = /^(0|[1-9]\d{0,14})$/;

export type DeviceKey = {
  /** Keep on the device, in Keychain / Keystore. Never send it anywhere. */
  secretKey: string;
  /** Send to the verifier once, when the device is registered. */
  publicKey: string;
};

export type CodeSettings = {
  /**
   * Names the system or place the code is for, for example "example.com/gate".
   * It is signed but not shown in the code. Both sides must use the same value.
   */
  scope: string;
  /** How long one code lasts. Both sides must use the same value. Default: 30. */
  windowSeconds?: number;
};

export type RejectReason = 'malformed' | 'unknown-device' | 'bad-signature' | 'expired' | 'already-used';

export type VerifyResult =
  | { ok: true; deviceId: string }
  | { ok: false; reason: RejectReason };

export interface ReplayStore {
  /**
   * Record the key and return true, or return false if it is already recorded.
   * This must be atomic when several processes share the store.
   * The key can be forgotten after `expiresAt` (milliseconds since 1970).
   */
  claim(key: string, expiresAt: number): boolean | Promise<boolean>;
}

export type VerifierOptions = CodeSettings & {
  /** Return the public key of an active device, or null if it is unknown or revoked. */
  getPublicKey(deviceId: string): string | null | undefined | Promise<string | null | undefined>;
  /** How many windows before and after the current one are accepted. Default: 1. */
  tolerance?: number;
  /** Default: memory of this process. Use a shared store if you run more than one. */
  replayStore?: ReplayStore;
};

function windowLength({ scope, windowSeconds = 30 }: CodeSettings): number {
  if (typeof scope !== 'string' || scope === '' || /[\r\n]/.test(scope)) {
    throw new TypeError('scope must be a non-empty string without line breaks');
  }
  if (!Number.isInteger(windowSeconds) || windowSeconds < 5 || windowSeconds > 3600) {
    throw new RangeError('windowSeconds must be a whole number from 5 to 3600');
  }
  return windowSeconds;
}

function message(scope: string, seconds: number, deviceId: string, window: number): Uint8Array {
  return new TextEncoder().encode([VERSION, scope, seconds, deviceId, window].join('\n'));
}

/** Create a key pair for a device. Needs `crypto.getRandomValues`, or pass 32 random bytes. */
export function generateDeviceKey(randomBytes?: Uint8Array): DeviceKey {
  if (randomBytes && randomBytes.length !== 32) throw new RangeError('randomBytes must be 32 bytes long');
  const secret = randomBytes ?? ed25519.utils.randomSecretKey();
  return { secretKey: encode(secret), publicKey: encode(ed25519.getPublicKey(secret)) };
}

/** Create the current code. Works offline. Show the returned text as a QR code. */
export function createCode(
  options: CodeSettings & { deviceId: string; secretKey: string },
  now: number = Date.now(),
): string {
  const seconds = windowLength(options);
  if (!DEVICE_ID.test(options.deviceId)) throw new TypeError('deviceId may contain only A-Z, a-z, 0-9, _ and -, up to 64 characters');
  const secret = decode(options.secretKey, 32);
  if (!secret) throw new TypeError('secretKey is not valid');
  const window = Math.floor(now / (seconds * 1000));
  const signature = ed25519.sign(message(options.scope, seconds, options.deviceId, window), secret);
  return [VERSION, options.deviceId, window, encode(signature)].join('.');
}

/** Milliseconds until the code changes. Use it to schedule the next refresh. */
export function msUntilNextCode(windowSeconds = 30, now: number = Date.now()): number {
  const length = windowSeconds * 1000;
  return length - (now % length);
}

/** Replay store that lives in the memory of one process. */
export function memoryReplayStore(now: () => number = Date.now): ReplayStore {
  const used = new Map<string, number>();
  return {
    claim(key, expiresAt) {
      const time = now();
      for (const [k, expiry] of used) if (expiry <= time) used.delete(k);
      if (used.has(key)) return false;
      used.set(key, expiresAt);
      return true;
    },
  };
}

export function createVerifier(options: VerifierOptions) {
  const seconds = windowLength(options);
  const { scope, getPublicKey, tolerance = 1, replayStore = memoryReplayStore() } = options;
  if (!Number.isInteger(tolerance) || tolerance < 0 || tolerance > 10) {
    throw new RangeError('tolerance must be a whole number from 0 to 10');
  }

  return {
    /** Check scanned text. A valid code is accepted once. */
    async verify(text: string, now: number = Date.now()): Promise<VerifyResult> {
      const parts = typeof text === 'string' && text.length <= 200 ? text.trim().split('.') : [];
      const [version, deviceId = '', windowText = '', signatureText = ''] = parts;
      const signature = decode(signatureText, 64);
      if (parts.length !== 4 || version !== VERSION || !DEVICE_ID.test(deviceId) || !WINDOW.test(windowText) || !signature) {
        return { ok: false, reason: 'malformed' };
      }

      const storedKey = await getPublicKey(deviceId);
      if (!storedKey) return { ok: false, reason: 'unknown-device' };
      const publicKey = decode(storedKey, 32);
      if (!publicKey) throw new TypeError(`getPublicKey returned an invalid key for device ${deviceId}`);

      const window = Number(windowText);
      let genuine = false;
      try {
        genuine = ed25519.verify(signature, message(scope, seconds, deviceId, window), publicKey, { zip215: false });
      } catch {
        genuine = false;
      }
      if (!genuine) return { ok: false, reason: 'bad-signature' };

      const current = Math.floor(now / (seconds * 1000));
      if (Math.abs(window - current) > tolerance) return { ok: false, reason: 'expired' };

      // The key is built from the signed values, not from the scanned text.
      const expiresAt = (window + tolerance + 1) * seconds * 1000;
      const fresh = await replayStore.claim(JSON.stringify([scope, deviceId, window]), expiresAt);
      return fresh ? { ok: true, deviceId } : { ok: false, reason: 'already-used' };
    },
  };
}
