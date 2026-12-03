/**
 * LombokEncryptDecrypt — ECDH Key Agreement
 * Supported curves: P-256, P-384, P-521, X25519, X448
 * Reference: RFC 8422, RFC 7748, NIST SP 800-56A
 * @module asym/ecdh
 */

import { LombokCryptoError, ErrorCode } from '../errors.js';
import type { KeyPair } from '../types.js';
import { HAS_SUBTLE_CRYPTO, HAS_NODE_CRYPTO, PLATFORM } from '../platform/detect.js';

export type EcdhCurve = 'P-256' | 'P-384' | 'P-521' | 'X25519' | 'X448';

const CURVE_KEY_SIZES: Record<EcdhCurve, number> = {
  'P-256': 32,
  'P-384': 48,
  'P-521': 66,
  X25519: 32,
  X448: 56,
};

const SHARED_SECRET_SIZES: Record<EcdhCurve, number> = {
  'P-256': 32,
  'P-384': 48,
  'P-521': 66,
  X25519: 32,
  X448: 56,
};

// ── SubtleCrypto ECDH ────────────────────────────────────────────────────

async function generateSubtle(curve: EcdhCurve): Promise<KeyPair> {
  const params = curve.startsWith('X') ? { name: curve } : { name: 'ECDH', namedCurve: curve };
  const pair = await globalThis.crypto.subtle.generateKey(params as EcKeyGenParams, true, [
    'deriveKey',
    'deriveBits',
  ]);
  const [privJwk, pubRaw] = await Promise.all([
    globalThis.crypto.subtle.exportKey('jwk', (pair as CryptoKeyPair).privateKey),
    globalThis.crypto.subtle.exportKey('raw', (pair as CryptoKeyPair).publicKey),
  ]);
  const { base64ToBytes } = await import('../utils/encoding.js');
  const priv = base64ToBytes((privJwk as JsonWebKey).d ?? '');
  return { privateKey: priv, publicKey: new Uint8Array(pubRaw as ArrayBuffer) };
}

async function deriveSubtle(
  curve: EcdhCurve,
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): Promise<Uint8Array> {
  const { bytesToBase64Url } = await import('../utils/encoding.js');
  const algName = curve.startsWith('X') ? curve : 'ECDH';
  const privateKeyCopy = Uint8Array.from(privateKey);
  const publicKeyCopy = Uint8Array.from(publicKey);

  let privCk: CryptoKey;
  if (curve.startsWith('X')) {
    privCk = await globalThis.crypto.subtle.importKey(
      'raw',
      privateKeyCopy,
      { name: curve } as AlgorithmIdentifier,
      false,
      ['deriveBits'],
    );
  } else {
    const jwk: JsonWebKey = {
      kty: 'EC',
      crv: curve,
      d: bytesToBase64Url(privateKey),
      key_ops: ['deriveBits'],
    };
    privCk = await globalThis.crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDH', namedCurve: curve },
      false,
      ['deriveBits'],
    );
  }

  let pubCk: CryptoKey;
  if (curve.startsWith('X')) {
    pubCk = await globalThis.crypto.subtle.importKey(
      'raw',
      publicKeyCopy,
      { name: curve } as AlgorithmIdentifier,
      false,
      [],
    );
  } else {
    pubCk = await globalThis.crypto.subtle.importKey(
      'raw',
      publicKeyCopy,
      { name: 'ECDH', namedCurve: curve },
      false,
      [],
    );
  }

  const shared = await globalThis.crypto.subtle.deriveBits(
    { name: algName, public: pubCk } as EcdhKeyDeriveParams,
    privCk,
    SHARED_SECRET_SIZES[curve] * 8,
  );
  return new Uint8Array(shared);
}

// ── Node.js ECDH ──────────────────────────────────────────────────────────

async function generateNode(curve: EcdhCurve): Promise<KeyPair> {
  const { generateKeyPairSync } = await import('node:crypto');
  const { base64UrlToBytes } = await import('../utils/encoding.js');
  // Generate KeyObjects and export through JWK — never slice DER: the PKCS#8
  // ECPrivateKey (RFC 5915) carries the public point as its LAST field, so
  // tail-slicing the DER yields point bytes, not the scalar.
  const kp =
    curve === 'X25519'
      ? generateKeyPairSync('x25519')
      : curve === 'X448'
        ? generateKeyPairSync('x448')
        : generateKeyPairSync('ec', {
            namedCurve:
              curve === 'P-256' ? 'prime256v1' : curve === 'P-384' ? 'secp384r1' : 'secp521r1',
          });
  const jwkPriv = kp.privateKey.export({ format: 'jwk' });
  const jwkPub = kp.publicKey.export({ format: 'jwk' });
  const priv = base64UrlToBytes(String(jwkPriv.d ?? ''));
  let pub: Uint8Array;
  if (curve.startsWith('P')) {
    const x = base64UrlToBytes(String(jwkPub.x ?? ''));
    const y = base64UrlToBytes(String(jwkPub.y ?? ''));
    pub = new Uint8Array(1 + x.length + y.length);
    pub[0] = 0x04;
    pub.set(x, 1);
    pub.set(y, 1 + x.length);
  } else {
    pub = base64UrlToBytes(String(jwkPub.x ?? ''));
  }
  return { privateKey: priv, publicKey: pub };
}

async function deriveNode(
  curve: EcdhCurve,
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): Promise<Uint8Array> {
  const { diffieHellman, createPrivateKey, createPublicKey } = await import('node:crypto');
  const { bytesToBase64Url, concatBytes } = await import('../utils/encoding.js');
  if (curve.startsWith('X')) {
    // Raw OKP keys (RFC 8410). Node >= 24.22 validates OKP JWK consistency on
    // import: a private JWK whose x is not the public of d now throws
    // "Invalid JWK OKP key" — yet ECDH legitimately combines our scalar with
    // a foreign public. Import the private scalar through the fixed PKCS#8
    // wrapper instead (same pattern as src/core/ecc/ecdh.ts): the DER carries
    // no public part, so node derives it from the scalar itself. Byte layout
    // is RFC-mandated: ver || OID 1.3.101.110/111 || OCTET STRING{scalar}.
    const expectedPrivLen = curve === 'X25519' ? 32 : 56;
    if (privateKey.length !== expectedPrivLen) {
      throw new LombokCryptoError(
        ErrorCode.INVALID_KEY_SIZE,
        `${curve} private key must be ${expectedPrivLen} bytes, got ${privateKey.length}`,
        curve,
      );
    }
    const pkcs8Prefix = new Uint8Array(
      curve === 'X25519'
        ? [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22,
            0x04, 0x20,
          ]
        : [
            0x30, 0x46, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x04, 0x3a,
            0x04, 0x38,
          ],
    );
    const privK = createPrivateKey({
      key: Buffer.from(concatBytes(pkcs8Prefix, privateKey)),
      format: 'der',
      type: 'pkcs8',
    });
    const pubK = createPublicKey({
      key: { kty: 'OKP', crv: curve, x: bytesToBase64Url(publicKey) },
      format: 'jwk',
    });
    return new Uint8Array(diffieHellman({ privateKey: privK, publicKey: pubK }));
  }
  // P-curves: public key = uncompressed point (0x04 || X || Y). Import both
  // sides through JWK — createECDH().setPrivateKey(rawScalar) does not round
  // -trip the scalar reliably, while JWK import validates the key on-curve.
  const point = publicKey.subarray(1);
  const x = bytesToBase64Url(point.subarray(0, CURVE_KEY_SIZES[curve]));
  const y = bytesToBase64Url(point.subarray(CURVE_KEY_SIZES[curve]));
  try {
    const privK = createPrivateKey({
      key: { kty: 'EC', crv: curve, x, y, d: bytesToBase64Url(privateKey) },
      format: 'jwk',
    });
    const pubK = createPublicKey({
      key: { kty: 'EC', crv: curve, x, y },
      format: 'jwk',
    });
    return new Uint8Array(diffieHellman({ privateKey: privK, publicKey: pubK }));
  } catch {
    // Some node:crypto polyfills (notably Deno's) cannot import EC JWKs at
    // all — createPrivateKey fails with a bare "crypto error" inside
    // getKeyObjectHandleFromJwk. Fall back to the equivalent RFC 5480/5915
    // DER encodings (PKCS#8 for the scalar, SPKI for the point), which every
    // node-compatible runtime accepts. A genuinely invalid key still throws
    // on the DER import below, so error semantics are preserved.
    const privDerKey = createPrivateKey({
      key: buildPkcs8Ec(curve, privateKey) as unknown as Buffer,
      format: 'der',
      type: 'pkcs8',
    });
    const pubDerKey = createPublicKey({
      key: buildSpkiEc(curve, publicKey) as unknown as Buffer,
      format: 'der',
      type: 'spki',
    });
    return new Uint8Array(diffieHellman({ privateKey: privDerKey, publicKey: pubDerKey }));
  }
}

// ── Minimal DER encoding for EC keys (RFC 5480/5915) ─────────────────────

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function derTlv(tag: number, body: number[]): number[] {
  return [tag, ...derLength(body.length), ...body];
}

function derOid(oidText: string): number[] {
  const parts = oidText.split('.').map(Number);
  const body = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!;
    const chunk = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      chunk.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    body.push(...chunk);
  }
  return derTlv(0x06, body);
}

const EC_PUBLIC_KEY_OID = '1.2.840.10045.2.1';
const CURVE_OIDS: Record<string, string> = {
  'P-256': '1.2.840.10045.3.1.7',
  'P-384': '1.3.132.0.34',
  'P-521': '1.3.132.0.35',
};

/** PKCS#8 wrapper (RFC 5959) around an RFC 5915 ECPrivateKey scalar. */
function buildPkcs8Ec(curve: EcdhCurve, scalar: Uint8Array): Uint8Array {
  const size = CURVE_KEY_SIZES[curve];
  const d = new Uint8Array(size);
  d.set(scalar, size - scalar.length); // left-pad the scalar to curve size
  const algorithm = derTlv(0x30, [...derOid(EC_PUBLIC_KEY_OID), ...derOid(CURVE_OIDS[curve]!)]);
  const ecPrivateKey = derTlv(0x30, [0x02, 0x01, 0x01, 0x04, ...derLength(size), ...d]);
  return new Uint8Array(
    derTlv(0x30, [
      0x02,
      0x01,
      0x00,
      ...algorithm,
      0x04,
      ...derLength(ecPrivateKey.length),
      ...ecPrivateKey,
    ]),
  );
}

/** SPKI wrapper (RFC 5480) around an uncompressed EC point (0x04||X||Y). */
function buildSpkiEc(curve: EcdhCurve, point: Uint8Array): Uint8Array {
  const algorithm = derTlv(0x30, [...derOid(EC_PUBLIC_KEY_OID), ...derOid(CURVE_OIDS[curve]!)]);
  return new Uint8Array(
    derTlv(0x30, [...algorithm, 0x03, ...derLength(point.length + 1), 0x00, ...point]),
  );
}

// ── Public API ────────────────────────────────────────────────────────────

export interface EcdhCurveHandle {
  readonly CURVE: EcdhCurve;
  readonly KEY_SIZE: number;
  readonly SHARED_SECRET_SIZE: number;
  generateKeyPair(): Promise<KeyPair>;
  computeSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array>;
}

function makeCurve(curve: EcdhCurve): EcdhCurveHandle {
  return {
    /** Generate an ECDH key pair */
    async generateKeyPair(): Promise<KeyPair> {
      if (PLATFORM === 'node' && HAS_NODE_CRYPTO) return generateNode(curve);
      if (HAS_SUBTLE_CRYPTO) return generateSubtle(curve);
      throw new LombokCryptoError(
        ErrorCode.UNSUPPORTED_ALGORITHM,
        'ECDH requires WebCrypto or node:crypto in v0.1.0',
        { algorithm: `ECDH-${curve}` },
      );
    },

    /**
     * Compute shared secret.
     * Always run through HKDF before use as a key.
     */
    async computeSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
      if (PLATFORM === 'node' && HAS_NODE_CRYPTO) return deriveNode(curve, privateKey, publicKey);
      if (HAS_SUBTLE_CRYPTO) return deriveSubtle(curve, privateKey, publicKey);
      throw new LombokCryptoError(
        ErrorCode.UNSUPPORTED_ALGORITHM,
        'ECDH requires WebCrypto or node:crypto in v0.1.0',
        { algorithm: `ECDH-${curve}` },
      );
    },

    CURVE: curve,
    KEY_SIZE: CURVE_KEY_SIZES[curve],
    SHARED_SECRET_SIZE: SHARED_SECRET_SIZES[curve],
  };
}

export const ecdhP256 = makeCurve('P-256');
export const ecdhP384 = makeCurve('P-384');
export const ecdhP521 = makeCurve('P-521');
export const ecdhX25519 = makeCurve('X25519');
export const ecdhX448 = makeCurve('X448');

/** Generic ECDH — choose curve at call time */
export const ecdh = {
  P256: ecdhP256,
  P384: ecdhP384,
  P521: ecdhP521,
  X25519: ecdhX25519,
  X448: ecdhX448,
  async generateKeyPair(curve: EcdhCurve): Promise<KeyPair> {
    return makeCurve(curve).generateKeyPair();
  },
  async computeSharedSecret(
    curve: EcdhCurve,
    priv: Uint8Array,
    pub: Uint8Array,
  ): Promise<Uint8Array> {
    return makeCurve(curve).computeSharedSecret(priv, pub);
  },
};
