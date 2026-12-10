package com.example.b2b.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;

/**
 * HKDF with HMAC-SHA256 (RFC 5869). JDK 25 has {@code javax.crypto.KDF}; this project targets JDK 17, which does not,
 * so the two small steps are written out here and checked against the RFC's test vectors.
 * The browser side uses WebCrypto's built-in HKDF and must produce the same bytes.
 */
public final class Hkdf {

    private static final String HMAC = "HmacSHA256";
    private static final int HASH_LEN = 32;

    private Hkdf() {
    }

    /** Extract then expand: turns a raw ECDH secret into {@code length} bytes of uniform key material. */
    public static byte[] derive(byte[] salt, byte[] ikm, byte[] info, int length) {
        return expand(extract(salt, ikm), info, length);
    }

    public static byte[] extract(byte[] salt, byte[] ikm) {
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[HASH_LEN] : salt;
        return hmac(effectiveSalt, ikm);
    }

    public static byte[] expand(byte[] prk, byte[] info, int length) {
        if (length <= 0 || length > 255 * HASH_LEN) {
            throw new IllegalArgumentException("HKDF output length out of range: " + length);
        }
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(prk, HMAC));
            ByteArrayOutputStream out = new ByteArrayOutputStream(length);
            byte[] previous = new byte[0];
            for (int counter = 1; out.size() < length; counter++) {
                mac.update(previous);
                mac.update(info == null ? new byte[0] : info);
                mac.update((byte) counter);
                previous = mac.doFinal();
                out.write(previous, 0, Math.min(previous.length, length - out.size()));
            }
            return out.toByteArray();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF expand failed", e);
        }
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF extract failed", e);
        }
    }
}
