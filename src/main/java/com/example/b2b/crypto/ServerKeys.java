package com.example.b2b.crypto;

import com.example.b2b.config.B2bProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Long-term server keys. Stand-in for an HSM/KMS:
 * <ul>
 *   <li><b>signing key</b> (EC P-256): signs each handshake so the browser knows it is talking to this server.
 *       Its public half is shipped in the React bundle, which is safe.</li>
 *   <li><b>wrapping key</b> (AES-256): encrypts session keys before they go into the key store.</li>
 * </ul>
 * For local development the keys are generated into {@code .secrets/} (git-ignored) on first start. In production
 * set {@code b2b.crypto.generate-missing-keys=false} and replace this class with KMS/HSM calls, so the private key
 * never leaves the module.
 */
@Component
public class ServerKeys {

    private static final Logger log = LoggerFactory.getLogger(ServerKeys.class);

    private final PrivateKey signingPrivateKey;
    private final PublicKey signingPublicKey;
    private final SecretKey wrappingKey;

    public ServerKeys(B2bProperties props) throws IOException, GeneralSecurityException {
        B2bProperties.Crypto c = props.crypto();
        Path priv = c.signingKeyPath();
        Path pub = c.signingPublicKeyPath();
        Path wrap = c.wrappingKeyPath();

        if (!Files.exists(priv) || !Files.exists(pub)) {
            requireGeneration(c, priv);
            generateSigningKeys(priv, pub);
        }
        if (!Files.exists(wrap)) {
            requireGeneration(c, wrap);
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            writeSecret(wrap, key);
            log.warn("Generated a DEV wrapping key at {}", wrap.toAbsolutePath());
        }

        KeyFactory ec = KeyFactory.getInstance("EC");
        this.signingPrivateKey = ec.generatePrivate(new PKCS8EncodedKeySpec(readPem(priv)));
        this.signingPublicKey = ec.generatePublic(new X509EncodedKeySpec(
                Base64.getDecoder().decode(Files.readString(pub).trim())));
        this.wrappingKey = new SecretKeySpec(Files.readAllBytes(wrap), "AES");
        checkPairMatches();
        log.info("Handshake signing public key (ship this in the frontend): {}", signingPublicKeyBase64());
    }

    public PrivateKey signingPrivateKey() {
        return signingPrivateKey;
    }

    public PublicKey signingPublicKey() {
        return signingPublicKey;
    }

    /** Base64 SubjectPublicKeyInfo, the format WebCrypto's importKey('spki', ...) expects. */
    public String signingPublicKeyBase64() {
        return Base64.getEncoder().encodeToString(signingPublicKey.getEncoded());
    }

    SecretKey wrappingKey() {
        return wrappingKey;
    }

    private static void requireGeneration(B2bProperties.Crypto c, Path missing) {
        if (!c.generateMissingKeys()) {
            throw new IllegalStateException("Missing key file " + missing.toAbsolutePath()
                    + " and b2b.crypto.generate-missing-keys=false");
        }
    }

    private static void generateSigningKeys(Path priv, Path pub) throws IOException, GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = g.generateKeyPair();
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(pair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
        writeSecret(priv, pem.getBytes(StandardCharsets.US_ASCII));
        Files.writeString(pub, Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()) + "\n");
        log.warn("Generated a DEV handshake signing key at {}", priv.toAbsolutePath());
    }

    private static void writeSecret(Path path, byte[] content) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        Files.write(path, content);
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX file system (Windows)
        }
    }

    private static byte[] readPem(Path path) throws IOException {
        String body = Files.readString(path)
                .replaceAll("-----(BEGIN|END) [A-Z ]+-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }

    private void checkPairMatches() throws GeneralSecurityException {
        byte[] probe = "key-pair-check".getBytes(StandardCharsets.UTF_8);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(signingPrivateKey);
        s.update(probe);
        byte[] sig = s.sign();
        s.initVerify(signingPublicKey);
        s.update(probe);
        if (!s.verify(sig)) {
            throw new IllegalStateException("Signing private and public key files do not belong together");
        }
    }
}
