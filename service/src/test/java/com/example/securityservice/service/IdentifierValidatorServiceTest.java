package com.example.securityservice.service;

import com.example.securityservice.enums.IdentifierType;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class IdentifierValidatorServiceTest {

    private final IdentifierValidatorService validatorService = new IdentifierValidatorService();

    @Test
    void shouldValidateCnic() {
        assertTrue(validatorService.isValidIdentifier("3520212345671", IdentifierType.CNIC));
        assertTrue(validatorService.isValidIdentifier("1234567890123", IdentifierType.CNIC));
        
        assertFalse(validatorService.isValidIdentifier("35202-1234567-1", IdentifierType.CNIC));
        assertFalse(validatorService.isValidIdentifier("352021234567", IdentifierType.CNIC)); // 12 digits
        assertFalse(validatorService.isValidIdentifier("35202123456712", IdentifierType.CNIC)); // 14 digits
        assertFalse(validatorService.isValidIdentifier("ABC0212345671", IdentifierType.CNIC)); // non-numeric
    }

    @Test
    void shouldValidateNtn() {
        assertTrue(validatorService.isValidIdentifier("1000012-0", IdentifierType.NTN));
        assertTrue(validatorService.isValidIdentifier("9876543-1", IdentifierType.NTN));
        
        assertFalse(validatorService.isValidIdentifier("10000120", IdentifierType.NTN)); // missing dash
        assertFalse(validatorService.isValidIdentifier("100001-0", IdentifierType.NTN)); // 6 digits before dash
        assertFalse(validatorService.isValidIdentifier("1000012-01", IdentifierType.NTN)); // 2 digits after dash
        assertFalse(validatorService.isValidIdentifier("ABCDEFG-1", IdentifierType.NTN)); // non-numeric
    }

    @Test
    void shouldValidateRegIncNo() {
        assertTrue(validatorService.isValidIdentifier("1000012", IdentifierType.REG_INC_NO));
        assertTrue(validatorService.isValidIdentifier("9876543", IdentifierType.REG_INC_NO));
        
        assertFalse(validatorService.isValidIdentifier("100001", IdentifierType.REG_INC_NO)); // 6 digits
        assertFalse(validatorService.isValidIdentifier("10000123", IdentifierType.REG_INC_NO)); // 8 digits
        assertFalse(validatorService.isValidIdentifier("ABCDEFG", IdentifierType.REG_INC_NO)); // non-numeric
    }
}
