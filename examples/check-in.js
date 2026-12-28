// Run with: npm run example
import { createCode, createVerifier, generateDeviceKey } from 'rotating-qr';

const scope = 'example.com/front-door';

// On the phone, once: create a key and register its public part.
const key = generateDeviceKey();
const devices = new Map([['phone-1', key.publicKey]]);

// On the phone, each time: create a code and show it as a QR code.
const code = createCode({ scope, deviceId: 'phone-1', secretKey: key.secretKey });
console.log('Code to show:', code);

// At the scanner or on the server.
const verifier = createVerifier({ scope, getPublicKey: (id) => devices.get(id) });
console.log('First scan: ', await verifier.verify(code));
console.log('Second scan:', await verifier.verify(code));

devices.delete('phone-1');
console.log('Revoked:    ', await verifier.verify(code));
