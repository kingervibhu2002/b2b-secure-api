package com.example.b2b.admin;

import com.example.b2b.crypto.EncryptedApi;
import com.example.b2b.merchant.Masking;
import com.example.b2b.merchant.MerchantData;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigDecimal;
import java.util.List;

/** Operations view across all merchants. ROLE_ADMIN is checked twice: URL rule in SecurityConfig and @PreAuthorize. */
@RestController
@EncryptedApi
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    public record MerchantSummary(String merchantId, String legalName, String status, String settlementAccount,
                                  int transactionCount, BigDecimal capturedVolume) {
    }

    private final MerchantData data;

    public AdminController(MerchantData data) {
        this.data = data;
    }

    @GetMapping("/merchants")
    public List<MerchantSummary> merchants() {
        return data.merchants().stream().map(m -> {
            List<MerchantData.Transaction> txns = data.transactionsOf(m.id());
            BigDecimal volume = txns.stream().filter(t -> !"FAILED".equals(t.status()))
                    .map(MerchantData.Transaction::amount).reduce(BigDecimal.ZERO, BigDecimal::add);
            return new MerchantSummary(m.id(), m.legalName(), m.status(), Masking.lastFour(m.settlementAccount()),
                    txns.size(), volume);
        }).toList();
    }
}
