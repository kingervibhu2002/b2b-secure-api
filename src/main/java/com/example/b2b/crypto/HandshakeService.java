package com.example.b2b.crypto;

import com.example.b2b.config.B2bProperties;
import org.springframework.stereotype.Service;

import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * The key exchange that runs once per tab after login (guide steps 3-6):
 * ECDH with the browser's public key, HKDF to an AES-256 key, store it under sid:kid, sign the transcript.
 */
@Service
public class HandshakeService {

    public record Result(String sid, String kid, String publicKey, String signature, long expiresIn) {
    }

    private final ServerKeys serverKeys;
    private final SessionKeyStore keys;
    private final B2bProperties.Crypto config;
    private final SecureRandom random = new SecureRandom();
    private final ECParameterSpec p256;

    public HandshakeService(ServerKeys serverKeys, SessionKeyStore keys, B2bProperties props)
            throws GeneralSecurityException {
        this.serverKeys = serverKeys;
        this.keys = keys;
        this.config = props.crypto();
        this.p256 = ((ECPublicKey) newEphemeralPair().getPublic()).getParams();
    }

    public Result exchange(String sid, String clientPublicKeyBase64) {
        byte[] clientPub = decodeClientKey(clientPublicKeyBase64);
        try {
            PublicKey client = parseP256(clientPub);
            String kid = randomId();

            // Ephemeral server key pair: lives only inside this method, thrown away afterwards.
            KeyPair server = newEphemeralPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(server.getPrivate());
            ka.doPhase(client, true);
            byte[] shared = ka.generateSecret();

            byte[] label = (sid + "|" + kid).getBytes(StandardCharsets.UTF_8);
            byte[] aesBytes = Hkdf.derive(label, shared, config.hkdfInfo().getBytes(StandardCharsets.UTF_8), 32);
            Arrays.fill(shared, (byte) 0);
            SecretKey aes = new SecretKeySpec(aesBytes, "AES");
            Arrays.fill(aesBytes, (byte) 0);
            keys.save(sid, kid, aes, config.sessionKeyTtl());

            byte[] serverPub = server.getPublic().getEncoded();
            // P1363 = raw r||s, the signature format WebCrypto's ECDSA verify expects.
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(serverKeys.signingPrivateKey());
            s.update(clientPub);
            s.update(serverPub);
            s.update(label);

            Base64.Encoder b64 = Base64.getEncoder();
            return new Result(sid, kid, b64.encodeToString(serverPub), b64.encodeToString(s.sign()),
                    config.sessionKeyTtl().toSeconds());
        } catch (InvalidPublicKeyException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key exchange failed", e);
        }
    }

    private static byte[] decodeClientKey(String base64) {
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new InvalidPublicKeyException();
        }
    }

    /** Accepts only a valid point on P-256; anything else (other curves, malformed bytes) is rejected. */
    private PublicKey parseP256(byte[] spki) {
        try {
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            if (!(key instanceof ECPublicKey ec)
                    || !ec.getParams().getCurve().equals(p256.getCurve())
                    || !ec.getParams().getGenerator().equals(p256.getGenerator())) {
                throw new InvalidPublicKeyException();
            }
            return key;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new InvalidPublicKeyException();
        }
    }

    private static KeyPair newEphemeralPair() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    private String randomId() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
