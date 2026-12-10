package com.example.b2b.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

@ConfigurationProperties("b2b")
public record B2bProperties(Jwt jwt, Crypto crypto, Cors cors, List<DemoUser> demoUsers) {

    public record Jwt(String issuer, Duration ttl) {
    }

    public record Crypto(
            Duration sessionKeyTtl,
            String hkdfInfo,
            Path signingKeyPath,
            Path signingPublicKeyPath,
            Path wrappingKeyPath,
            boolean generateMissingKeys) {
    }

    public record Cors(List<String> allowedOrigins) {
    }

    /** Demo users only. A real deployment authenticates against an identity provider. */
    public record DemoUser(String username, String password, List<String> roles, String merchantId) {
    }
}
