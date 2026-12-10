package com.example.b2b.merchant;

/** Responses carry the minimum: account and card numbers are masked server-side, even inside encrypted payloads. */
public final class Masking {

    private Masking() {
    }

    public static String lastFour(String value) {
        if (value == null || value.length() <= 4) {
            return "****";
        }
        return "*".repeat(value.length() - 4) + value.substring(value.length() - 4);
    }
}
