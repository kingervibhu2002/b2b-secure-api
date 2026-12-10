package com.example.b2b;

import com.example.b2b.crypto.ServerKeys;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * End to end through the real filter chain. The test client does exactly what the React app does:
 * login, ECDH handshake with signature check, HKDF, then AES-GCM decrypt with AAD sid|kid|requestId.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SecureApiIntegrationTest {

    static final Path KEY_DIR;

    static {
        try {
            KEY_DIR = Files.createTempDirectory("b2b-test-keys");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void keyPaths(DynamicPropertyRegistry r) {
        r.add("b2b.crypto.signing-key-path", () -> KEY_DIR.resolve("signing-key.pem").toString());
        r.add("b2b.crypto.signing-public-key-path", () -> KEY_DIR.resolve("signing-public-key.txt").toString());
        r.add("b2b.crypto.wrapping-key-path", () -> KEY_DIR.resolve("wrapping-key.bin").toString());
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    ObjectMapper json;
    @Autowired
    ServerKeys serverKeys;

    record Session(String token, String sid, String kid, SecretKey key) {
    }

    // ---------------------------------------------------------------- authentication

    @Test
    void wrongPasswordAndUnknownUserGetTheSameAnswer() throws Exception {
        for (String body : new String[]{creds("alice", "nope"), creds("mallory", "x")}) {
            MockHttpServletResponse res = mvc.perform(post("/auth/login")
                    .contentType(MediaType.APPLICATION_JSON).content(body)).andReturn().getResponse();
            assertThat(res.getStatus()).isEqualTo(401);
            assertThat(res.getContentAsString()).contains("BAD_CREDENTIALS");
        }
    }

    @Test
    void apiAndHandshakeNeedAToken() throws Exception {
        assertThat(mvc.perform(get("/api/merchant/profile")).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(post("/session/key").contentType(MediaType.APPLICATION_JSON).content("{\"publicKey\":\"x\"}"))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/api/merchant/profile").header("Authorization", "Bearer not-a-jwt"))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void tokenCarriesRolesAndMerchant() throws Exception {
        String token = login("alice", "alice-pass-1");
        JsonNode me = json.readTree(mvc.perform(get("/auth/me").header("Authorization", "Bearer " + token))
                .andReturn().getResponse().getContentAsString());
        assertThat(me.get("roles").get(0).asText()).isEqualTo("MERCHANT");
        assertThat(me.get("merchantId").asText()).isEqualTo("M-100");
    }

    // ---------------------------------------------------------------- encryption

    @Test
    void responsesAreEncryptedAndDecryptWithTheSessionKey() throws Exception {
        Session s = handshake(login("alice", "alice-pass-1"));
        String rid = UUID.randomUUID().toString();
        MockHttpServletResponse res = mvc.perform(api(get("/api/merchant/profile"), s, rid)).andReturn().getResponse();

        assertThat(res.getStatus()).isEqualTo(200);
        JsonNode wire = json.readTree(res.getContentAsString());
        assertThat(wire.size()).isEqualTo(1);                       // only {"data": "..."} on the wire
        assertThat(res.getContentAsString()).doesNotContain("Acme", "M-100");
        assertThat(res.getHeader("enc-iv")).isNotBlank();
        assertThat(res.getHeader("Cache-Control")).contains("no-store");

        JsonNode profile = decrypt(s, rid, res);
        assertThat(profile.get("merchantId").asText()).isEqualTo("M-100");
        assertThat(profile.get("settlementAccount").asText()).isEqualTo("**********7812");
    }

    @Test
    void everyResponseGetsAFreshIv() throws Exception {
        Session s = handshake(login("alice", "alice-pass-1"));
        String iv1 = mvc.perform(api(get("/api/merchant/profile"), s, UUID.randomUUID().toString()))
                .andReturn().getResponse().getHeader("enc-iv");
        String iv2 = mvc.perform(api(get("/api/merchant/profile"), s, UUID.randomUUID().toString()))
                .andReturn().getResponse().getHeader("enc-iv");
        assertThat(iv1).isNotEqualTo(iv2);
    }

    @Test
    void aResponseCannotBeReplayedOntoAnotherRequest() throws Exception {
        Session s = handshake(login("alice", "alice-pass-1"));
        String rid = UUID.randomUUID().toString();
        MockHttpServletResponse res = mvc.perform(api(get("/api/merchant/profile"), s, rid)).andReturn().getResponse();
        // Same key, different request id in the AAD: GCM authentication fails.
        assertThatThrownBy(() -> decrypt(s, UUID.randomUUID().toString(), res)).isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void twoTabsGetTwoIndependentKeys() throws Exception {
        String token = login("alice", "alice-pass-1");
        Session tab1 = handshake(token);
        Session tab2 = handshake(token);
        assertThat(tab1.sid()).isEqualTo(tab2.sid());
        assertThat(tab1.kid()).isNotEqualTo(tab2.kid());
        for (Session tab : new Session[]{tab1, tab2}) {
            String rid = UUID.randomUUID().toString();
            assertThat(decrypt(tab, rid, mvc.perform(api(get("/api/merchant/profile"), tab, rid)).andReturn().getResponse())
                    .get("merchantId").asText()).isEqualTo("M-100");
        }
    }

    @Test
    void noKeyIdMeansPlainKeyRequiredError() throws Exception {
        String token = login("alice", "alice-pass-1");
        MockHttpServletResponse res = mvc.perform(get("/api/merchant/profile")
                .header("Authorization", "Bearer " + token)
                .header("X-Request-Id", UUID.randomUUID().toString())).andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(401);
        assertThat(res.getHeader("enc-iv")).isNull();
        assertThat(json.readTree(res.getContentAsString()).get("code").asText()).isEqualTo("KEY_REQUIRED");
    }

    @Test
    void anotherSessionsKeyIdIsRejected() throws Exception {
        Session bob = handshake(login("bob", "bob-pass-1"));
        String aliceToken = login("alice", "alice-pass-1");
        Session stolen = new Session(aliceToken, bob.sid(), bob.kid(), bob.key());
        MockHttpServletResponse res = mvc.perform(api(get("/api/merchant/profile"), stolen, UUID.randomUUID().toString()))
                .andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(401);
        assertThat(res.getContentAsString()).contains("KEY_REQUIRED");
    }

    @Test
    void requestIdIsRequired() throws Exception {
        Session s = handshake(login("alice", "alice-pass-1"));
        MockHttpServletResponse res = mvc.perform(get("/api/merchant/profile")
                .header("Authorization", "Bearer " + s.token()).header("X-Key-Id", s.kid())).andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(res.getContentAsString()).contains("REQUEST_ID_REQUIRED");
    }

    @Test
    void malformedClientPublicKeyIsRejected() throws Exception {
        String token = login("alice", "alice-pass-1");
        for (String bad : new String[]{"not-base64!!", Base64.getEncoder().encodeToString("junk".getBytes())}) {
            MockHttpServletResponse res = mvc.perform(post("/session/key").header("Authorization", "Bearer " + token)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(json.writeValueAsString(Map.of("publicKey", bad)))).andReturn().getResponse();
            assertThat(res.getStatus()).isEqualTo(400);
            assertThat(res.getContentAsString()).contains("INVALID_PUBLIC_KEY");
        }
    }

    // ---------------------------------------------------------------- authorisation

    @Test
    void rolesAreEnforced() throws Exception {
        Session alice = handshake(login("alice", "alice-pass-1"));
        Session admin = handshake(login("admin", "admin-pass-1"));

        assertThat(mvc.perform(api(get("/api/admin/merchants"), alice, UUID.randomUUID().toString()))
                .andReturn().getResponse().getStatus()).isEqualTo(403);
        assertThat(mvc.perform(api(get("/api/merchant/profile"), admin, UUID.randomUUID().toString()))
                .andReturn().getResponse().getStatus()).isEqualTo(403);

        String rid = UUID.randomUUID().toString();
        JsonNode merchants = decrypt(admin, rid,
                mvc.perform(api(get("/api/admin/merchants"), admin, rid)).andReturn().getResponse());
        assertThat(merchants).hasSize(2);
    }

    @Test
    void merchantsOnlySeeTheirOwnTransactions() throws Exception {
        Session bob = handshake(login("bob", "bob-pass-1"));
        String rid = UUID.randomUUID().toString();
        JsonNode txns = decrypt(bob, rid,
                mvc.perform(api(get("/api/merchant/transactions"), bob, rid)).andReturn().getResponse());
        assertThat(txns).hasSize(2);
        txns.forEach(t -> assertThat(t.get("id").asText()).startsWith("T-2"));
        assertThat(txns.get(0).get("card").asText()).endsWith("0005").startsWith("*");
    }

    @Test
    void cannotRefundAnotherMerchantsTransaction() throws Exception {
        Session alice = handshake(login("alice", "alice-pass-1"));
        MockHttpServletResponse res = mvc.perform(refund(alice, "T-2001", UUID.randomUUID().toString(), "10.00"))
                .andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(404);
        assertThat(res.getContentAsString()).contains("TRANSACTION_NOT_FOUND");
    }

    // ---------------------------------------------------------------- writes

    @Test
    void refundsAreIdempotent() throws Exception {
        Session alice = handshake(login("alice", "alice-pass-1"));
        String key = UUID.randomUUID().toString();

        String rid1 = UUID.randomUUID().toString();
        MockHttpServletResponse first = mvc.perform(refund(alice, "T-1001", key, "100.00", rid1)).andReturn().getResponse();
        assertThat(first.getStatus()).isEqualTo(201);
        String rid2 = UUID.randomUUID().toString();
        MockHttpServletResponse retry = mvc.perform(refund(alice, "T-1001", key, "100.00", rid2)).andReturn().getResponse();
        assertThat(retry.getStatus()).isEqualTo(200);
        assertThat(decrypt(alice, rid2, retry).get("refundId").asText())
                .isEqualTo(decrypt(alice, rid1, first).get("refundId").asText());

        MockHttpServletResponse changed = mvc.perform(refund(alice, "T-1001", key, "999.00")).andReturn().getResponse();
        assertThat(changed.getStatus()).isEqualTo(409);
    }

    @Test
    void aWriteWithoutAKeyIsRejectedBeforeItRuns() throws Exception {
        String token = login("alice", "alice-pass-1");
        MockHttpServletResponse res = mvc.perform(post("/api/merchant/transactions/T-1002/refunds")
                .header("Authorization", "Bearer " + token)
                .header("X-Request-Id", UUID.randomUUID().toString())
                .header("Idempotency-Key", UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"amount\":10.00,\"reason\":\"test\"}")).andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(401);

        Session alice = handshake(token);
        String rid = UUID.randomUUID().toString();
        JsonNode txns = decrypt(alice, rid,
                mvc.perform(api(get("/api/merchant/transactions"), alice, rid)).andReturn().getResponse());
        JsonNode t1002 = null;
        for (JsonNode t : txns) {
            if (t.get("id").asText().equals("T-1002")) {
                t1002 = t;
            }
        }
        assertThat(t1002).isNotNull();
        assertThat(t1002.get("refunded").decimalValue()).isZero(); // the refund never happened
    }

    @Test
    void refundNeedsAnIdempotencyKey() throws Exception {
        Session alice = handshake(login("alice", "alice-pass-1"));
        MockHttpServletResponse res = mvc.perform(api(post("/api/merchant/transactions/T-1003/refunds"), alice,
                        UUID.randomUUID().toString())
                .contentType(MediaType.APPLICATION_JSON).content("{\"amount\":1.00,\"reason\":\"x\"}"))
                .andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(400);
        assertThat(res.getContentAsString()).contains("MISSING_HEADER_IDEMPOTENCY_KEY");
    }

    // ---------------------------------------------------------------- logout

    @Test
    void logoutRevokesTheTokenAndItsKeys() throws Exception {
        Session s = handshake(login("bob", "bob-pass-1"));
        assertThat(mvc.perform(post("/auth/logout").header("Authorization", "Bearer " + s.token()))
                .andReturn().getResponse().getStatus()).isEqualTo(204);
        assertThat(mvc.perform(api(get("/api/merchant/profile"), s, UUID.randomUUID().toString()))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/auth/me").header("Authorization", "Bearer " + s.token()))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    // ---------------------------------------------------------------- client side, as the browser does it

    private String login(String user, String password) throws Exception {
        MockHttpServletResponse res = mvc.perform(post("/auth/login")
                .contentType(MediaType.APPLICATION_JSON).content(creds(user, password))).andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(200);
        return json.readTree(res.getContentAsString()).get("accessToken").asText();
    }

    private Session handshake(String token) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair mine = g.generateKeyPair();
        byte[] myPub = mine.getPublic().getEncoded();

        MockHttpServletResponse res = mvc.perform(post("/session/key").header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("publicKey", Base64.getEncoder().encodeToString(myPub)))))
                .andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(200);
        JsonNode body = json.readTree(res.getContentAsString());
        String sid = body.get("sid").asText();
        String kid = body.get("kid").asText();
        byte[] theirPub = Base64.getDecoder().decode(body.get("publicKey").asText());
        byte[] label = (sid + "|" + kid).getBytes(StandardCharsets.UTF_8);

        Signature verify = Signature.getInstance("SHA256withECDSAinP1363Format");
        verify.initVerify(serverKeys.signingPublicKey());
        verify.update(myPub);
        verify.update(theirPub);
        verify.update(label);
        assertThat(verify.verify(Base64.getDecoder().decode(body.get("signature").asText())))
                .as("handshake signature").isTrue();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(mine.getPrivate());
        ka.doPhase(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(theirPub)), true);
        byte[] aes = com.example.b2b.crypto.Hkdf.derive(label, ka.generateSecret(),
                "b2b-response-v1".getBytes(StandardCharsets.UTF_8), 32);
        return new Session(token, sid, kid, new SecretKeySpec(aes, "AES"));
    }

    private JsonNode decrypt(Session s, String requestId, MockHttpServletResponse res) throws Exception {
        byte[] iv = Base64.getDecoder().decode(res.getHeader("enc-iv"));
        byte[] sealed = Base64.getDecoder().decode(json.readTree(res.getContentAsString()).get("data").asText());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, s.key(), new GCMParameterSpec(128, iv));
        cipher.updateAAD((s.sid() + "|" + s.kid() + "|" + requestId).getBytes(StandardCharsets.UTF_8));
        return json.readTree(cipher.doFinal(sealed));
    }

    private static MockHttpServletRequestBuilder api(MockHttpServletRequestBuilder req, Session s, String requestId) {
        return req.header("Authorization", "Bearer " + s.token())
                .header("X-Key-Id", s.kid())
                .header("X-Request-Id", requestId);
    }

    private MockHttpServletRequestBuilder refund(Session s, String txn, String idemKey, String amount) {
        return refund(s, txn, idemKey, amount, UUID.randomUUID().toString());
    }

    private MockHttpServletRequestBuilder refund(Session s, String txn, String idemKey, String amount, String rid) {
        return api(post("/api/merchant/transactions/" + txn + "/refunds"), s, rid)
                .header("Idempotency-Key", idemKey)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"amount\":" + amount + ",\"reason\":\"customer request\"}");
    }

    private static String creds(String user, String password) {
        return "{\"username\":\"" + user + "\",\"password\":\"" + password + "\"}";
    }
}
