package com.example.b2b.crypto;

import javax.crypto.SecretKey;

/** Resolved by {@link SessionKeyInterceptor} before the handler runs, used by {@link EncryptResponseAdvice} after. */
record ResponseCryptoContext(String sid, String kid, String requestId, SecretKey key) {

    static final String ATTRIBUTE = ResponseCryptoContext.class.getName();

    /** Additional authenticated data: binds the ciphertext to this session, this key and this request. */
    String aad() {
        return sid + "|" + kid + "|" + requestId;
    }
}
