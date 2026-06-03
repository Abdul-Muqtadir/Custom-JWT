package com.example.securityservice.service;

import com.example.securityservice.enums.IdentifierType;
import org.springframework.stereotype.Service;

import java.util.regex.Pattern;

@Service
public class IdentifierValidatorService {

    private static final Pattern CNIC_PATTERN = Pattern.compile("^\\d{13}$");
    private static final Pattern NTN_PATTERN = Pattern.compile("^\\d{7}-\\d{1}$");
    private static final Pattern REG_INC_NO_PATTERN = Pattern.compile("^\\d{7}$");

    public boolean isValidIdentifier(String identifier, IdentifierType type) {
        if (identifier == null || type == null) {
            return false;
        }

        switch (type) {
            case CNIC:
                return CNIC_PATTERN.matcher(identifier).matches();
            case NTN:
                return NTN_PATTERN.matcher(identifier).matches();
            case REG_INC_NO:
                return REG_INC_NO_PATTERN.matcher(identifier).matches();
            default:
                return false;
        }
    }
}
