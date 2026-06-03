package com.example.securityservice.dto;

import com.example.securityservice.enums.IdentifierType;
import lombok.Data;

@Data
public class TaxpayerIdentity {
    private String identifier;
    private IdentifierType type;
}
