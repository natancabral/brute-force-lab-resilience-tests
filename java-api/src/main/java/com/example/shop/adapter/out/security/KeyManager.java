package com.example.shop.adapter.out.security;

import com.example.shop.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Set;
import java.util.UUID;

/**
 * Generates (on first boot) and loads an Ed25519 keypair used to sign/verify access tokens.
 * Keys live at {@code <data-dir>/keys/{private.pk8,public.spki,kid.txt}} with 0600 permissions
 * (best-effort; ignored on filesystems that don't support POSIX permissions, e.g. Windows).
 */
@Component
public class KeyManager {

    private static final Logger log = LoggerFactory.getLogger(KeyManager.class);

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String kid;

    public KeyManager(AppProperties props) {
        try {
            Path keysDir = Path.of(props.getDataDir(), "keys");
            Files.createDirectories(keysDir);

            Path privPath = keysDir.resolve("private.pk8");
            Path pubPath = keysDir.resolve("public.spki");
            Path kidPath = keysDir.resolve("kid.txt");

            if (Files.exists(privPath) && Files.exists(pubPath) && Files.exists(kidPath)) {
                KeyFactory kf = KeyFactory.getInstance("Ed25519");
                this.privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(privPath)));
                this.publicKey = kf.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(pubPath)));
                this.kid = Files.readString(kidPath).trim();
                log.info("Loaded existing Ed25519 signing key, kid={}", kid);
            } else {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
                KeyPair kp = kpg.generateKeyPair();
                this.privateKey = kp.getPrivate();
                this.publicKey = kp.getPublic();
                this.kid = UUID.randomUUID().toString();

                writePrivate(privPath, privateKey.getEncoded());
                writePrivate(pubPath, publicKey.getEncoded());
                Files.writeString(kidPath, kid);
                tryRestrictPermissions(kidPath);
                log.info("Generated new Ed25519 signing key, kid={}", kid);
            }
        } catch (IOException | NoSuchAlgorithmException | java.security.spec.InvalidKeySpecException e) {
            throw new IllegalStateException("Failed to initialize JWT signing keys", e);
        }
    }

    private void writePrivate(Path path, byte[] bytes) throws IOException {
        Files.write(path, bytes);
        tryRestrictPermissions(path);
    }

    private void tryRestrictPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem (e.g. Windows) - best effort only.
        }
    }

    public PrivateKey privateKey() { return privateKey; }
    public PublicKey publicKey() { return publicKey; }
    public String kid() { return kid; }
}
