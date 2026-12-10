package com.example.b2b.crypto;

public class InvalidRequestIdException extends RuntimeException {
    public InvalidRequestIdException() {
        super(null, null, false, false);
    }
}
