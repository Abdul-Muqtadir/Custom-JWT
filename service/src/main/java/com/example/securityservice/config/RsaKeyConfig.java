package com.example.securityservice.config;

import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Configuration;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

@Configuration
@Getter
@Slf4j
public class RsaKeyConfig {

    private RSAPrivateKey privateKey;
    private RSAPublicKey publicKey;

    public RsaKeyConfig() {
        try {
            log.info("Generating RSA Key Pair on startup...");
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            KeyPair keyPair = keyPairGenerator.generateKeyPair();
            this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
            this.publicKey = (RSAPublicKey) keyPair.getPublic();
            log.info("RSA Key Pair generated successfully.");
        } catch (NoSuchAlgorithmException e) {
            log.error("Failed to generate RSA Key Pair", e);
            throw new RuntimeException(e);
        }
    }

    public String getPublicKeyAsPem() {
        String base64Encoded = Base64.getEncoder().encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" +
                base64Encoded.replaceAll("(.{64})", "$1\n") +
                "\n-----END PUBLIC KEY-----";
    }
}
