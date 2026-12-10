package com.example.b2b.auth;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Remembers logged-out sessions until their tokens would have expired anyway, so a stolen token stops working at
 * logout. Single-node for the demo; with several pods this belongs in the same shared store as the session keys.
 */
@Component
public class SessionRegistry {

    private final Map<String, Instant> revokedUntil = new ConcurrentHashMap<>();
    private final Clock clock;

    public SessionRegistry(Clock clock) {
        this.clock = clock;
    }

    public void revoke(String sid, Instant tokenExpiry) {
        Instant now = clock.instant();
        revokedUntil.values().removeIf(until -> until.isBefore(now));
        revokedUntil.put(sid, tokenExpiry);
    }

    public boolean isRevoked(String sid) {
        Instant until = revokedUntil.get(sid);
        return until != null && until.isAfter(clock.instant());
    }
}
