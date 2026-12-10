package com.example.b2b.web;

import org.springframework.http.HttpStatus;

/** A client-facing error: a status plus a stable code. Never put data in the message. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public ApiException(HttpStatus status, String code) {
        super(code, null, false, false);
        this.status = status;
        this.code = code;
    }

    public static ApiException notFound(String code) {
        return new ApiException(HttpStatus.NOT_FOUND, code);
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }
}
