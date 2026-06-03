package com.example.securityservice.controller;

import com.example.securityservice.config.RsaKeyConfig;
import com.example.securityservice.dto.*;
import com.example.securityservice.service.IdentifierValidatorService;
import com.example.securityservice.service.JwtService;
import com.example.securityservice.service.TokenRevocationService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SignatureException;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final JwtService jwtService;
    private final TokenRevocationService tokenRevocationService;
    private final IdentifierValidatorService identifierValidatorService;
    private final RsaKeyConfig rsaKeyConfig;

    @PostMapping("/validate")
    public ResponseEntity<ValidationResponse> validateToken(@Valid @RequestBody TokenRequest request) {
        try {
            Claims claims = jwtService.extractAllClaims(request.getToken());

            if (!jwtService.isTokenValid(claims)) {
                return buildInvalidResponse("REVOKED"); // isTokenValid returns false if revoked or expired (covered by ExpiredJwtException below generally)
            }

            ValidationResponse response = ValidationResponse.builder()
                    .valid(true)
                    .userId(claims.getSubject())
                    .identifier(claims.get("identifier", String.class))
                    .identifierType(com.example.securityservice.enums.IdentifierType.valueOf(claims.get("identifierType", String.class)))
                    .roles((List<String>) claims.get("roles", List.class))
                    .expiresAt(claims.getExpiration().toInstant())
                    .build();

            return ResponseEntity.ok(response);

        } catch (ExpiredJwtException e) {
            return buildInvalidResponse("EXPIRED");
        } catch (SignatureException e) {
            return buildInvalidResponse("INVALID_SIGNATURE");
        } catch (MalformedJwtException | IllegalArgumentException e) {
            return buildInvalidResponse("MALFORMED");
        }
    }

    private ResponseEntity<ValidationResponse> buildInvalidResponse(String reason) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                ValidationResponse.builder()
                        .valid(false)
                        .reason(reason)
                        .build()
        );
    }

    @PostMapping("/validate/role")
    public ResponseEntity<Void> validateRole(@Valid @RequestBody ValidateRoleRequest request) {
        Claims claims = jwtService.extractAllClaims(request.getToken()); // Can throw, handled by GlobalExceptionHandler

        if (!jwtService.isTokenValid(claims)) {
             return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build(); // Revoked
        }

        if (jwtService.hasRole(claims, request.getRequiredRole())) {
            return ResponseEntity.ok().build();
        } else {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
    }

    @PostMapping("/refresh")
    public ResponseEntity<RefreshResponse> refreshToken(@Valid @RequestBody RefreshRequest request) {
        // Evaluate refresh token. If invalid, throws exceptions to GlobalExceptionHandler
        Claims claims = jwtService.extractAllClaims(request.getRefreshToken());
        
        if (!jwtService.isTokenValid(claims)) {
            throw new IllegalArgumentException("Invalid or revoked refresh token");
        }

        String userId = claims.getSubject();
        String identifier = claims.get("identifier", String.class);
        String identifierTypeStr = claims.get("identifierType", String.class);
        List<String> roles = (List<String>) claims.get("roles", List.class);

        String newAccessToken = jwtService.generateAccessToken(userId, identifier, identifierTypeStr, roles);

        return ResponseEntity.ok(RefreshResponse.builder()
                .accessToken(newAccessToken)
                .expiresIn(900) // 15 minutes as per properties
                .build());
    }

    @PostMapping("/revoke")
    public ResponseEntity<Void> revokeToken(@Valid @RequestBody TokenRequest request) {
        Claims claims = jwtService.extractAllClaims(request.getToken()); // could throw exception if invalid token
        tokenRevocationService.revoke(claims.getId(), claims.getExpiration().toInstant());
        return ResponseEntity.ok().build();
    }

    @GetMapping(value = "/public-key", produces = "application/x-pem-file")
    public ResponseEntity<String> getPublicKey() {
        return ResponseEntity.ok(rsaKeyConfig.getPublicKeyAsPem());
    }

    @PostMapping("/identifier/validate")
    public ResponseEntity<ValidationResponse> validateIdentifier(@RequestBody TaxpayerIdentity request) {
        if (!identifierValidatorService.isValidIdentifier(request.getIdentifier(), request.getType())) {
            return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(
                    ValidationResponse.builder()
                            .valid(false)
                            .reason("Invalid " + request.getType().name() + " format")
                            .build()
            );
        }
        return ResponseEntity.ok(ValidationResponse.builder().valid(true).build());
    }

    @PostMapping("/token/issue")
    public ResponseEntity<TokenIssueResponse> issueToken(@Valid @RequestBody TokenIssueRequest request) {
        if (!identifierValidatorService.isValidIdentifier(request.getIdentifier(), request.getIdentifierType())) {
            throw new com.example.securityservice.exception.InvalidIdentifierFormatException("Invalid " + request.getIdentifierType().name() + " format");
        }

        String accessToken = jwtService.generateAccessToken(request.getUserId(), request.getIdentifier(), request.getIdentifierType().name(), request.getRoles());
        String refreshToken = jwtService.generateRefreshToken(request.getUserId(), request.getIdentifier(), request.getIdentifierType().name(), request.getRoles());

        return ResponseEntity.ok(TokenIssueResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .expiresIn(900)
                .identifierType(request.getIdentifierType().name())
                .build());
    }
}
