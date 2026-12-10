package com.example.b2b.crypto;

import com.example.b2b.auth.TokenService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Authenticated (needs the login token) but not encrypted: this is the call that creates the key. */
@RestController
public class HandshakeController {

    public record KeyRequest(@NotBlank @Size(max = 256) String publicKey) {
    }

    private final HandshakeService handshake;

    public HandshakeController(HandshakeService handshake) {
        this.handshake = handshake;
    }

    @PostMapping("/session/key")
    public HandshakeService.Result exchange(@Valid @RequestBody KeyRequest req, @AuthenticationPrincipal Jwt jwt) {
        // sid comes from the verified token, never from the request body.
        return handshake.exchange(jwt.getClaimAsString(TokenService.SID_CLAIM), req.publicKey());
    }
}
