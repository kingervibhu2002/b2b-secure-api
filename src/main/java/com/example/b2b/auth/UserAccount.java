package com.example.b2b.auth;

import java.util.List;

/** @param merchantId null for users who do not belong to a merchant (e.g. ADMIN) */
public record UserAccount(String username, String passwordHash, List<String> roles, String merchantId) {
}
