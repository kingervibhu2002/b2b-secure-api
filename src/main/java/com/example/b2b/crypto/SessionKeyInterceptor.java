package com.example.b2b.crypto;

import com.example.b2b.auth.TokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.regex.Pattern;

/**
 * Runs before every {@link EncryptedApi} handler and finds the session key up front.
 * <p>
 * Doing this before the handler (rather than in the response advice, as the guide's sketch does) matters for writes:
 * if the key were only looked up after a refund had been executed, the client would get 401 for an operation that
 * already happened.
 */
@Component
public class SessionKeyInterceptor implements HandlerInterceptor {

    public static final String KEY_ID_HEADER = "X-Key-Id";
    public static final String REQUEST_ID_HEADER = "X-Request-Id";

    private static final Pattern UUID = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private final SessionKeyStore keys;

    public SessionKeyInterceptor(SessionKeyStore keys) {
        this.keys = keys;
    }

    static boolean isEncrypted(HandlerMethod handler) {
        return handler.hasMethodAnnotation(EncryptedApi.class)
                || AnnotatedElementUtils.hasAnnotation(handler.getBeanType(), EncryptedApi.class);
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        if (!(handler instanceof HandlerMethod method) || !isEncrypted(method)) {
            return true;
        }
        String requestId = request.getHeader(REQUEST_ID_HEADER);
        if (requestId == null || !UUID.matcher(requestId).matches()) {
            throw new InvalidRequestIdException();
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            throw new KeyMissingException();
        }
        String sid = jwt.getClaimAsString(TokenService.SID_CLAIM);
        String kid = request.getHeader(KEY_ID_HEADER);
        var key = keys.find(sid, kid).orElseThrow(KeyMissingException::new);
        request.setAttribute(ResponseCryptoContext.ATTRIBUTE, new ResponseCryptoContext(sid, kid, requestId, key));
        return true;
    }
}
