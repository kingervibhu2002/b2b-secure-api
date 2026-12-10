package com.example.b2b.crypto;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.MethodParameter;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.json.AbstractJackson2HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Encrypts the JSON body of every {@link EncryptedApi} handler with AES-256-GCM:
 * a fresh random 96-bit IV per response (sent in the {@code enc-iv} header) and AAD = "sid|kid|requestId".
 * <p>
 * Only handler return values are touched. Error bodies come from exception handlers in other classes, so
 * {@link #supports} is false for them and they stay plain (and must carry no sensitive data).
 */
@RestControllerAdvice
public class EncryptResponseAdvice implements ResponseBodyAdvice<Object> {

    public static final String IV_HEADER = "enc-iv";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    /** What actually goes on the wire for an encrypted response. */
    public record EncryptedBody(String data) {
    }

    private final ObjectMapper mapper;
    private final SecureRandom random = new SecureRandom();

    public EncryptResponseAdvice(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        boolean marked = returnType.hasMethodAnnotation(EncryptedApi.class)
                || AnnotatedElementUtils.hasAnnotation(returnType.getContainingClass(), EncryptedApi.class);
        if (marked && !AbstractJackson2HttpMessageConverter.class.isAssignableFrom(converterType)) {
            // String/byte[] return types bypass the JSON converter; refuse rather than send plaintext.
            throw new IllegalStateException("@EncryptedApi handlers must return JSON objects: " + returnType.getMethod());
        }
        return marked;
    }

    @Override
    public Object beforeBodyWrite(Object body, MethodParameter returnType, MediaType contentType,
                                  Class<? extends HttpMessageConverter<?>> converterType,
                                  ServerHttpRequest request, ServerHttpResponse response) {
        ResponseCryptoContext ctx = request instanceof ServletServerHttpRequest servlet
                ? (ResponseCryptoContext) servlet.getServletRequest().getAttribute(ResponseCryptoContext.ATTRIBUTE)
                : null;
        if (ctx == null) {
            // The interceptor did not run (e.g. path not under /api). Never fall back to plaintext.
            throw new IllegalStateException("No session key resolved for encrypted handler " + returnType.getMethod());
        }
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, ctx.key(), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(ctx.aad().getBytes(StandardCharsets.UTF_8));
            byte[] sealed = cipher.doFinal(mapper.writeValueAsBytes(body));
            response.getHeaders().set(IV_HEADER, Base64.getEncoder().encodeToString(iv));
            response.getHeaders().setCacheControl("no-store");
            return new EncryptedBody(Base64.getEncoder().encodeToString(sealed));
        } catch (GeneralSecurityException | JsonProcessingException e) {
            throw new IllegalStateException("Response encryption failed", e);
        }
    }
}
