package com.example.b2b.web;

import com.example.b2b.crypto.InvalidPublicKeyException;
import com.example.b2b.crypto.InvalidRequestIdException;
import com.example.b2b.crypto.KeyMissingException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;

import java.util.Map;

/**
 * Error bodies are plain JSON with only a code. This class is not @EncryptedApi, so its responses are never
 * encrypted: the client must be able to read KEY_REQUIRED even when it has no key.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(KeyMissingException.class)
    ResponseEntity<Map<String, String>> keyMissing() {
        return error(HttpStatus.UNAUTHORIZED, "KEY_REQUIRED");
    }

    @ExceptionHandler(InvalidRequestIdException.class)
    ResponseEntity<Map<String, String>> requestId() {
        return error(HttpStatus.BAD_REQUEST, "REQUEST_ID_REQUIRED");
    }

    @ExceptionHandler(InvalidPublicKeyException.class)
    ResponseEntity<Map<String, String>> publicKey() {
        return error(HttpStatus.BAD_REQUEST, "INVALID_PUBLIC_KEY");
    }

    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String, String>> api(ApiException e) {
        return error(e.status(), e.code());
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HandlerMethodValidationException.class,
            HttpMessageNotReadableException.class})
    ResponseEntity<Map<String, String>> invalid() {
        return error(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED");
    }

    @ExceptionHandler(MissingRequestHeaderException.class)
    ResponseEntity<Map<String, String>> missingHeader(MissingRequestHeaderException e) {
        return error(HttpStatus.BAD_REQUEST, "MISSING_HEADER_" + e.getHeaderName().toUpperCase().replace('-', '_'));
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String code) {
        return ResponseEntity.status(status).body(Map.of("code", code));
    }
}
