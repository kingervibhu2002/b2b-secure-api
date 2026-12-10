package com.example.b2b.crypto;

import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Single-node {@link SessionKeyStore} for the demo. Keys are stored wrapped, expire after their TTL, and a session
 * may hold at most {@value #MAX_KEYS_PER_SESSION} keys (one per open tab), so a client looping on the handshake
 * cannot fill memory. Replace with a Redis/Aerospike implementation (same contract, native TTL) to run several pods.
 */
@Component
public class InMemorySessionKeyStore implements SessionKeyStore {

    static final int MAX_KEYS_PER_SESSION = 5;

    private record Entry(byte[] wrappedKey, Instant createdAt, Instant expiresAt) {
    }

    private final Map<String, Map<String, Entry>> bySession = new ConcurrentHashMap<>();
    private final KeyWrapper wrapper;
    private final Clock clock;

    public InMemorySessionKeyStore(KeyWrapper wrapper, Clock clock) {
        this.wrapper = wrapper;
        this.clock = clock;
    }

    @Override
    public void save(String sid, String kid, SecretKey key, Duration ttl) {
        Instant now = clock.instant();
        purgeExpired(now);
        Map<String, Entry> keys = bySession.computeIfAbsent(sid, s -> new ConcurrentHashMap<>());
        synchronized (keys) {
            while (keys.size() >= MAX_KEYS_PER_SESSION) {
                keys.entrySet().stream()
                        .min(Comparator.comparing(e -> e.getValue().createdAt()))
                        .ifPresent(oldest -> keys.remove(oldest.getKey()));
            }
            keys.put(kid, new Entry(wrapper.wrap(key), now, now.plus(ttl)));
        }
    }

    @Override
    public Optional<SecretKey> find(String sid, String kid) {
        if (sid == null || kid == null) {
            return Optional.empty();
        }
        Map<String, Entry> keys = bySession.get(sid);
        Entry entry = keys == null ? null : keys.get(kid);
        if (entry == null) {
            return Optional.empty();
        }
        if (!entry.expiresAt().isAfter(clock.instant())) {
            keys.remove(kid);
            return Optional.empty();
        }
        return Optional.of(wrapper.unwrap(entry.wrappedKey()));
    }

    @Override
    public void deleteAll(String sid) {
        bySession.remove(sid);
    }

    private void purgeExpired(Instant now) {
        bySession.values().forEach(keys -> keys.values().removeIf(e -> !e.expiresAt().isAfter(now)));
        bySession.values().removeIf(Map::isEmpty);
    }
}
