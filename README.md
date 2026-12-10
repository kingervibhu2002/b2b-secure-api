# b2b-secure-api

Spring Boot 3 (Java 17) backend for the B2B portal, implementing the design in
*"B2B Portal: Secure API Responses, Complete Guide"*:

- **JWT authentication**: `POST /auth/login` issues an RS256 access token with `sub`, `sid` (session id), `roles` and
  `merchant_id`. It is validated as an OAuth2 resource server.
- **Authorisation**: role rules on URLs (`/api/merchant/**` → `MERCHANT`, `/api/admin/**` → `ADMIN`) plus
  `@PreAuthorize`. Every merchant query is scoped to the token's `merchant_id`, never to an id the client sends.
- **Per-session response encryption**: no static key anywhere. After login, the browser and the server run an **ECDH
  P-256** handshake signed with the server's long-term key, and both derive an **AES-256** key with **HKDF-SHA256**.
  Every protected response is **AES-GCM** encrypted with a fresh IV and **AAD = `sid|kid|requestId`**.

Frontend: [`b2b-secure-portal`](../b2b-secure-portal) (React).

## Run

```bash
mvn spring-boot:run          # http://localhost:8080
mvn test                     # 20 tests (RFC 5869 vectors + end-to-end security tests)
```

On first start it generates **dev** keys in `.secrets/` (git-ignored, owner-only permissions) and logs the handshake
signing **public** key. The frontend's `npm run sync-key` copies that public key into the React app.

Demo users (`application.yml`): `alice / alice-pass-1` (merchant M-100), `bob / bob-pass-1` (merchant M-200),
`admin / admin-pass-1` (admin).

## Endpoints

| Endpoint | Auth | Encrypted | Notes |
|---|---|---|---|
| `POST /auth/login` | public | no | `{accessToken, expiresIn, user}`; same 401 for unknown user and wrong password |
| `POST /auth/logout` | token | no | revokes the token's `sid` and deletes all its session keys |
| `GET /auth/me` | token | no | identity from the token |
| `POST /session/key` | token | no | the ECDH handshake: `{publicKey}` → `{sid, kid, publicKey, signature, expiresIn}` |
| `GET /api/merchant/profile` | MERCHANT | yes | settlement account masked |
| `GET /api/merchant/transactions` | MERCHANT | yes | own transactions only, card numbers masked |
| `POST /api/merchant/transactions/{id}/refunds` | MERCHANT | yes | requires `Idempotency-Key`; another merchant's txn → 404 |
| `GET /api/admin/merchants` | ADMIN | yes | all merchants |

Encrypted calls must send `Authorization: Bearer …`, `X-Key-Id: <kid>` and `X-Request-Id: <uuid>`. The response is
`{"data": "<base64 ciphertext+tag>"}` with the IV in the `enc-iv` header. Errors are always plain `{"code": "..."}`.

## How it maps to the guide

| Guide | Here |
|---|---|
| Handshake steps 3–6 (ECDH, HKDF, save, sign) | `crypto/HandshakeService` |
| HKDF (`javax.crypto.KDF` needs JDK 25) | `crypto/Hkdf`: RFC 5869 by hand, tested against the RFC's vectors |
| Key store under `sid:kid`, TTL, wrapped by KMS | `crypto/SessionKeyStore`, `InMemorySessionKeyStore`, `KeyWrapper` (AES-KW) |
| Signing key in HSM/KMS | `crypto/ServerKeys` (dev stand-in: file in `.secrets/`) |
| `EncryptAdvice` | `crypto/EncryptResponseAdvice` + `crypto/SessionKeyInterceptor` |
| Error responses stay plain | `web/ApiExceptionHandler` (not `@EncryptedApi`) |
| Logout deletes every key of the sid | `AuthController.logout` |
| HSTS, strict CORS, explicit public routes | `config/SecurityConfig` |

### Deliberate differences from the guide's sketch

- **The key is checked before the handler runs, not after.** The guide's sketch looks up the key in
  `beforeBodyWrite`. If the key had expired, a refund would execute and the client would still get 401.
  `SessionKeyInterceptor` resolves it in `preHandle`, so `KEY_REQUIRED` means nothing ran. There's a test for this.
- **Logout really revokes the JWT.** `SessionActiveValidator` rejects tokens whose `sid` has logged out.
- **Inputs are hardened.** The client public key must be a valid P-256 point, `X-Request-Id` must be a UUID, and each
  session holds at most 5 keys (one per tab), so a handshake loop can't fill memory.
- **`@EncryptedApi` handlers that return `String`/`byte[]` fail loudly** instead of slipping out as plaintext.
- **Java 17 / Spring Boot 3.4** rather than JDK 25 / Spring Boot 4, to match the other services. HKDF is implemented by hand.

## Before production

- Replace `ServerKeys` with KMS/HSM calls (signing never leaves the module; wrap with a KMS key) and set
  `b2b.crypto.generate-missing-keys=false`.
- Replace `InMemorySessionKeyStore` and `SessionRegistry` with a shared store (Redis/Aerospike) so several pods work.
- Replace the demo users with your identity provider. Add rate limiting on `/auth/login`.
- Terminate TLS in front (Cloudflare/Kong) and make sure no gateway logs request or response bodies.
