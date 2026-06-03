package com.example.securityservice.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
public class ValidateRoleRequest {
    @NotBlank(message = "Token is required")
    private String token;

    @NotBlank(message = "Required role is required")
    private String requiredRole;
}
