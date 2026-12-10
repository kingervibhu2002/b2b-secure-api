package com.example.b2b.auth;

import com.example.b2b.crypto.SessionKeyStore;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Login, logout and "who am I". These responses are not payload-encrypted: no session key exists yet at login. */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserDirectory users;
    private final TokenService tokens;
    private final SessionRegistry sessions;
    private final SessionKeyStore keys;
    private final Clock clock;

    public AuthController(UserDirectory users, TokenService tokens, SessionRegistry sessions, SessionKeyStore keys,
                          Clock clock) {
        this.users = users;
        this.tokens = tokens;
        this.sessions = sessions;
        this.keys = keys;
        this.clock = clock;
    }

    public record LoginRequest(@NotBlank @Size(max = 64) String username, @NotBlank @Size(max = 128) String password) {
    }

    public record UserView(String username, List<String> roles, String merchantId) {
    }

    public record LoginResponse(String accessToken, String tokenType, long expiresIn, UserView user) {
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest req) {
        return users.authenticate(req.username(), req.password())
                .<ResponseEntity<?>>map(user -> {
                    TokenService.IssuedToken token = tokens.issue(user);
                    long expiresIn = Duration.between(clock.instant(), token.expiresAt()).toSeconds();
                    return ResponseEntity.ok(new LoginResponse(token.value(), "Bearer", expiresIn,
                            new UserView(user.username(), user.roles(), user.merchantId())));
                })
                // Same answer for unknown user and wrong password.
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("code", "BAD_CREDENTIALS")));
    }

    /** Revokes the token's session and deletes every session key (all tabs) created under it. */
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal Jwt jwt) {
        String sid = jwt.getClaimAsString(TokenService.SID_CLAIM);
        sessions.revoke(sid, jwt.getExpiresAt());
        keys.deleteAll(sid);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public UserView me(@AuthenticationPrincipal Jwt jwt) {
        return new UserView(jwt.getSubject(), jwt.getClaimAsStringList(TokenService.ROLES_CLAIM),
                jwt.getClaimAsString(TokenService.MERCHANT_CLAIM));
    }
}
