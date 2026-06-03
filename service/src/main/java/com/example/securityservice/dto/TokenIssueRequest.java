package com.example.securityservice.dto;

import com.example.securityservice.enums.IdentifierType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.List;

@Data
public class TokenIssueRequest {
    @NotBlank(message = "User ID is required")
    private String userId;

    @NotBlank(message = "Identifier is required")
    private String identifier;

    @NotNull(message = "Identifier Type is required")
    private IdentifierType identifierType;

    @NotNull(message = "Roles are required")
    private List<String> roles;
}
