package com.example.b2b.auth;

import com.example.b2b.config.B2bProperties;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Demo user store. Swap for your identity provider or user database. */
@Component
public class UserDirectory {

    private final PasswordEncoder encoder;
    private final Map<String, UserAccount> users;
    /** Compared against when the username is unknown, so both paths cost one BCrypt check (no user enumeration by timing). */
    private final String dummyHash;

    public UserDirectory(B2bProperties props, PasswordEncoder encoder) {
        this.encoder = encoder;
        this.dummyHash = encoder.encode("dummy-password-for-timing");
        this.users = props.demoUsers().stream()
                .map(u -> new UserAccount(u.username(), encoder.encode(u.password()), u.roles(), u.merchantId()))
                .collect(Collectors.toUnmodifiableMap(UserAccount::username, Function.identity()));
    }

    public Optional<UserAccount> authenticate(String username, String password) {
        UserAccount user = users.get(username);
        boolean matches = encoder.matches(password, user == null ? dummyHash : user.passwordHash());
        return user != null && matches ? Optional.of(user) : Optional.empty();
    }

    public Optional<UserAccount> find(String username) {
        return Optional.ofNullable(users.get(username));
    }
}
