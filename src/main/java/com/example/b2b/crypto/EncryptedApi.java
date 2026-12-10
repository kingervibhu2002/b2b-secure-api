package com.example.b2b.crypto;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a controller (or method) whose successful JSON responses are encrypted with the caller's session key.
 * Calls without a valid X-Key-Id are rejected with 401 KEY_REQUIRED <em>before</em> the handler runs.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface EncryptedApi {
}
