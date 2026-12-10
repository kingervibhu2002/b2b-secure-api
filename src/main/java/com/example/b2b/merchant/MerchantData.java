package com.example.b2b.merchant;

import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory sample data standing in for the real merchant and payments databases. */
@Component
public class MerchantData {

    public record Merchant(String id, String legalName, String taxId, String settlementAccount, String ifsc,
                           String contactEmail, String status) {
    }

    public record Transaction(String id, String merchantId, BigDecimal amount, String currency, String status,
                              String cardNumber, Instant createdAt) {
    }

    public record Refund(String id, String transactionId, BigDecimal amount, String reason, Instant createdAt) {
    }

    private final Map<String, Merchant> merchants = Map.of(
            "M-100", new Merchant("M-100", "Acme Traders Pvt Ltd", "29ABCDE1234F1Z5", "50100234567812",
                    "HDFC0001234", "finance@acme.example", "ACTIVE"),
            "M-200", new Merchant("M-200", "Globex Retail LLP", "27PQRSX9876K1Z2", "912010045678901",
                    "UTIB0000456", "accounts@globex.example", "ACTIVE"));

    private final List<Transaction> transactions = List.of(
            txn("T-1001", "M-100", "2499.00", "CAPTURED", "4111111111111111", "2026-12-01T10:15:00Z"),
            txn("T-1002", "M-100", "120.50", "CAPTURED", "5555555555554444", "2026-12-02T08:40:00Z"),
            txn("T-1003", "M-100", "8999.99", "SETTLED", "4012888888881881", "2026-12-03T17:05:00Z"),
            txn("T-2001", "M-200", "15000.00", "CAPTURED", "378282246310005", "2026-12-02T12:00:00Z"),
            txn("T-2002", "M-200", "640.00", "FAILED", "6011111111111117", "2026-12-04T09:30:00Z"));

    private final Map<String, List<Refund>> refundsByTransaction = new ConcurrentHashMap<>();

    private static Transaction txn(String id, String merchant, String amount, String status, String card, String at) {
        return new Transaction(id, merchant, new BigDecimal(amount), "INR", status, card, Instant.parse(at));
    }

    public Optional<Merchant> merchant(String id) {
        return Optional.ofNullable(merchants.get(id));
    }

    public List<Merchant> merchants() {
        return merchants.values().stream().sorted((a, b) -> a.id().compareTo(b.id())).toList();
    }

    public List<Transaction> transactionsOf(String merchantId) {
        return transactions.stream().filter(t -> t.merchantId().equals(merchantId)).toList();
    }

    public Optional<Transaction> transaction(String id) {
        return transactions.stream().filter(t -> t.id().equals(id)).findFirst();
    }

    public List<Refund> refundsOf(String transactionId) {
        return refundsByTransaction.getOrDefault(transactionId, List.of());
    }

    public Refund addRefund(Refund refund) {
        refundsByTransaction.computeIfAbsent(refund.transactionId(), k -> Collections.synchronizedList(new ArrayList<>()))
                .add(refund);
        return refund;
    }
}
