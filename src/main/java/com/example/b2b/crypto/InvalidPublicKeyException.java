package com.example.b2b.crypto;

public class InvalidPublicKeyException extends RuntimeException {
    public InvalidPublicKeyException() {
        super(null, null, false, false);
    }
}
