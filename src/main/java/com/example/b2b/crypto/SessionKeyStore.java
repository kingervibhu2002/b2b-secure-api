package com.example.b2b.crypto;

import javax.crypto.SecretKey;
import java.time.Duration;
import java.util.Optional;

/**
 * Where per-session AES keys live between the handshake and later API calls.
 * Keys are stored under sid + kid, so two tabs of one login each get their own key.
 * With more than one pod this must be a shared store (Redis, Aerospike...), always with a TTL.
 */
public interface SessionKeyStore {

    void save(String sid, String kid, SecretKey key, Duration ttl);

    Optional<SecretKey> find(String sid, String kid);

    /** Called on logout: removes the keys of every tab of the session. */
    void deleteAll(String sid);
}
