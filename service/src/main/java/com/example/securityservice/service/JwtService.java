package com.example.securityservice.service;

import com.example.securityservice.config.RsaKeyConfig;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Service
public class JwtService {

    private final RsaKeyConfig rsaKeyConfig;
    private final TokenRevocationService tokenRevocationService;

    @Value("${jwt.access-token-expiry}")
    private long accessTokenExpiry;

    @Value("${jwt.refresh-token-expiry}")
    private long refreshTokenExpiry;

    public JwtService(RsaKeyConfig rsaKeyConfig, TokenRevocationService tokenRevocationService) {
        this.rsaKeyConfig = rsaKeyConfig;
        this.tokenRevocationService = tokenRevocationService;
    }

    public Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(rsaKeyConfig.getPublicKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public boolean isTokenValid(Claims claims) {
        // Checking blacklist
        String jti = claims.getId();
        if (tokenRevocationService.isRevoked(jti)) {
            return false;
        }
        return !isTokenExpired(claims);
    }

    public boolean isTokenExpired(Claims claims) {
        return claims.getExpiration().before(new Date());
    }

    public boolean hasRole(Claims claims, String expectedRole) {
        List<?> roles = claims.get("roles", List.class);
        if (roles == null) {
            return false;
        }
        return roles.contains(expectedRole);
    }
    
    public String generateAccessToken(String userId, String identifier, String identifierType, List<String> roles) {
        return generateToken(userId, identifier, identifierType, roles, accessTokenExpiry);
    }

    public String generateRefreshToken(String userId, String identifier, String identifierType, List<String> roles) {
        return generateToken(userId, identifier, identifierType, roles, refreshTokenExpiry);
    }

    private String generateToken(String userId, String identifier, String identifierType, List<String> roles, long expirationTimeSeconds) {
        return Jwts.builder()
                .subject(userId)
                .claim("userId", userId)
                .claim("identifier", identifier)
                .claim("identifierType", identifierType)
                .claim("roles", roles)
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(expirationTimeSeconds)))
                .signWith(rsaKeyConfig.getPrivateKey(), Jwts.SIG.RS256)
                .compact();
    }
}
