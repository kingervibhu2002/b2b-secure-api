package com.example.b2b.crypto;

import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.Key;

/**
 * Wraps session keys with AES Key Wrap (RFC 3394) before they are stored, so a dump of the key store alone is
 * useless. Stand-in for KMS Encrypt/Decrypt (or a data key from KMS GenerateDataKey).
 */
@Component
public class KeyWrapper {

    private final SecretKey wrappingKey;

    public KeyWrapper(ServerKeys serverKeys) {
        this.wrappingKey = serverKeys.wrappingKey();
    }

    public byte[] wrap(SecretKey key) {
        try {
            Cipher cipher = Cipher.getInstance("AESWrap");
            cipher.init(Cipher.WRAP_MODE, wrappingKey);
            return cipher.wrap(key);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key wrap failed", e);
        }
    }

    public SecretKey unwrap(byte[] wrapped) {
        try {
            Cipher cipher = Cipher.getInstance("AESWrap");
            cipher.init(Cipher.UNWRAP_MODE, wrappingKey);
            Key key = cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
            return (SecretKey) key;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key unwrap failed", e);
        }
    }
}
