package com.example.securityservice.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Data;

import com.example.securityservice.enums.IdentifierType;

import java.time.Instant;
import java.util.List;

@Data
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ValidationResponse {
    private boolean valid;
    private String userId;
    private String identifier;
    private IdentifierType identifierType;
    private List<String> roles;
    private Instant expiresAt;
    private String reason; // EXPIRED | INVALID_SIGNATURE | MALFORMED | REVOKED
}
