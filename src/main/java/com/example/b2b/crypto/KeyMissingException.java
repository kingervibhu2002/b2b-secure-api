package com.example.b2b.crypto;

public class KeyMissingException extends RuntimeException {
    public KeyMissingException() {
        super(null, null, false, false);
    }
}
