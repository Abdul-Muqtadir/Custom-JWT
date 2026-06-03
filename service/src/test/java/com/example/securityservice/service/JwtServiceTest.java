package com.example.securityservice.service;

import com.example.securityservice.config.RsaKeyConfig;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JwtServiceTest {

    private JwtService jwtService;
    private RsaKeyConfig rsaKeyConfig;

    @Mock
    private TokenRevocationService tokenRevocationService;

    @BeforeEach
    void setUp() {
        rsaKeyConfig = new RsaKeyConfig(); // Automatically generates keys
        jwtService = new JwtService(rsaKeyConfig, tokenRevocationService);
        ReflectionTestUtils.setField(jwtService, "accessTokenExpiry", 900L);
        ReflectionTestUtils.setField(jwtService, "refreshTokenExpiry", 604800L);
    }

    @Test
    void shouldGenerateAndValidateAccessToken() {
        String token = jwtService.generateAccessToken("123", "3520212345671", "CNIC", List.of("ROLE_USER"));
        assertNotNull(token);

        Claims claims = jwtService.extractAllClaims(token);
        assertEquals("123", claims.getSubject());
        assertEquals("3520212345671", claims.get("identifier"));
        assertEquals("CNIC", claims.get("identifierType"));
        assertTrue(jwtService.hasRole(claims, "ROLE_USER"));
        assertFalse(jwtService.hasRole(claims, "ROLE_ADMIN"));
        
        when(tokenRevocationService.isRevoked(claims.getId())).thenReturn(false);
        assertTrue(jwtService.isTokenValid(claims));
    }

    @Test
    void shouldFailValidationIfRevoked() {
        String token = jwtService.generateAccessToken("123", "3520212345671", "CNIC", List.of("ROLE_USER"));
        Claims claims = jwtService.extractAllClaims(token);

        when(tokenRevocationService.isRevoked(claims.getId())).thenReturn(true);
        assertFalse(jwtService.isTokenValid(claims));
    }
}
