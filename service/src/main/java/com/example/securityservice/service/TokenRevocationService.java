package com.example.securityservice.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
@Slf4j
public class TokenRevocationService {

    // K: jti, V: expiry Instant
    private final Map<String, Instant> blacklist = new ConcurrentHashMap<>();

    /**
     * Add a token to the blacklist.
     * @param jti JWT ID
     * @param expiresAt The time when the token would naturally expire
     */
    public void revoke(String jti, Instant expiresAt) {
        if (jti != null && expiresAt != null) {
            blacklist.put(jti, expiresAt);
            log.info("Token jti={} revoked until {}", jti, expiresAt);
        }
    }

    /**
     * Check if a token is in the blacklist and hasn't naturally expired.
     */
    public boolean isRevoked(String jti) {
        if (jti == null) {
            return false;
        }
        Instant expiry = blacklist.get(jti);
        if (expiry != null) {
            if (Instant.now().isAfter(expiry)) {
                // Technically we can clean it up lazily here as well
                blacklist.remove(jti);
                return false;
            }
            return true;
        }
        return false;
    }

    /**
     * Evict expired entries every 10 minutes.
     */
    @Scheduled(fixedRate = 600000)
    public void cleanUpBlacklist() {
        log.info("Running scheduled cleanup of token blacklist");
        Instant now = Instant.now();
        blacklist.entrySet().removeIf(entry -> now.isAfter(entry.getValue()));
        log.info("Blacklist cleanup complete. Current size: {}", blacklist.size());
    }
}
