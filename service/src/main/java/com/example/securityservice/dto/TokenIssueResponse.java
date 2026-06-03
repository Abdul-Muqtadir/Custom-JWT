package com.example.securityservice.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class TokenIssueResponse {
    private String accessToken;
    private String refreshToken;
    private long expiresIn;
    private String identifierType;
}
