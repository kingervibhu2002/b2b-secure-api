package com.example.b2b.merchant;

import com.example.b2b.auth.TokenService;
import com.example.b2b.crypto.EncryptedApi;
import com.example.b2b.web.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Merchant self-service. Requires ROLE_MERCHANT (SecurityConfig), and every query is scoped to the merchant_id
 * claim of the verified token, never to an id sent by the client. All responses are encrypted.
 */
@RestController
@EncryptedApi
@RequestMapping("/api/merchant")
public class MerchantController {

    public record ProfileView(String merchantId, String legalName, String taxId, String settlementAccount,
                              String ifsc, String contactEmail, String status) {
    }

    public record TransactionView(String id, BigDecimal amount, String currency, String status, String card,
                                  Instant createdAt, BigDecimal refunded) {
    }

    public record RefundRequest(
            @NotNull @DecimalMin(value = "0.01") @Digits(integer = 9, fraction = 2) BigDecimal amount,
            @NotBlank @Size(max = 140) String reason) {
    }

    public record RefundView(String refundId, String transactionId, BigDecimal amount, String reason,
                             Instant createdAt, BigDecimal totalRefunded) {
    }

    private record IdempotentResult(String merchantId, RefundRequest request, RefundView result) {
    }

    private final MerchantData data;
    private final Clock clock;
    /** Idempotency-Key -> first result. A retried refund returns the original instead of refunding twice. */
    private final Map<String, IdempotentResult> idempotency = new ConcurrentHashMap<>();

    public MerchantController(MerchantData data, Clock clock) {
        this.data = data;
        this.clock = clock;
    }

    @GetMapping("/profile")
    public ProfileView profile(@AuthenticationPrincipal Jwt jwt) {
        MerchantData.Merchant m = data.merchant(merchantId(jwt))
                .orElseThrow(() -> ApiException.notFound("MERCHANT_NOT_FOUND"));
        return new ProfileView(m.id(), m.legalName(), m.taxId(), Masking.lastFour(m.settlementAccount()), m.ifsc(),
                m.contactEmail(), m.status());
    }

    @GetMapping("/transactions")
    public List<TransactionView> transactions(@AuthenticationPrincipal Jwt jwt) {
        return data.transactionsOf(merchantId(jwt)).stream().map(this::view).toList();
    }

    /** A write: needs an Idempotency-Key so that a client retry can never refund twice. */
    @PostMapping("/transactions/{id}/refunds")
    public ResponseEntity<RefundView> refund(@AuthenticationPrincipal Jwt jwt, @PathVariable String id,
                                             @RequestHeader("Idempotency-Key") @Size(min = 8, max = 64) String idempotencyKey,
                                             @Valid @RequestBody RefundRequest req) {
        String merchantId = merchantId(jwt);
        IdempotentResult previous = idempotency.get(idempotencyKey);
        if (previous != null) {
            if (!previous.merchantId().equals(merchantId) || !sameRequest(previous.request(), req)) {
                throw new ApiException(HttpStatus.CONFLICT, "IDEMPOTENCY_KEY_REUSED");
            }
            return ResponseEntity.ok(previous.result());
        }
        synchronized (this) {
            previous = idempotency.get(idempotencyKey);
            if (previous != null) {
                return ResponseEntity.ok(previous.result());
            }
            // Another merchant's transaction looks exactly like a missing one: no existence leak.
            MerchantData.Transaction txn = data.transaction(id)
                    .filter(t -> t.merchantId().equals(merchantId))
                    .orElseThrow(() -> ApiException.notFound("TRANSACTION_NOT_FOUND"));
            if (!"CAPTURED".equals(txn.status()) && !"SETTLED".equals(txn.status())) {
                throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "NOT_REFUNDABLE");
            }
            BigDecimal already = refunded(txn.id());
            if (already.add(req.amount()).compareTo(txn.amount()) > 0) {
                throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "REFUND_EXCEEDS_AMOUNT");
            }
            MerchantData.Refund refund = data.addRefund(new MerchantData.Refund(
                    "R-" + java.util.UUID.randomUUID().toString().substring(0, 8), txn.id(), req.amount(),
                    req.reason(), clock.instant()));
            RefundView view = new RefundView(refund.id(), txn.id(), refund.amount(), refund.reason(),
                    refund.createdAt(), refunded(txn.id()));
            idempotency.put(idempotencyKey, new IdempotentResult(merchantId, req, view));
            return ResponseEntity.status(HttpStatus.CREATED).body(view);
        }
    }

    private static boolean sameRequest(RefundRequest a, RefundRequest b) {
        return a.amount().compareTo(b.amount()) == 0 && a.reason().equals(b.reason());
    }

    private TransactionView view(MerchantData.Transaction t) {
        return new TransactionView(t.id(), t.amount(), t.currency(), t.status(), Masking.lastFour(t.cardNumber()),
                t.createdAt(), refunded(t.id()));
    }

    private BigDecimal refunded(String transactionId) {
        return data.refundsOf(transactionId).stream().map(MerchantData.Refund::amount)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
    }

    private static String merchantId(Jwt jwt) {
        String id = jwt.getClaimAsString(TokenService.MERCHANT_CLAIM);
        if (id == null) {
            throw new ApiException(HttpStatus.FORBIDDEN, "NO_MERCHANT");
        }
        return id;
    }
}
