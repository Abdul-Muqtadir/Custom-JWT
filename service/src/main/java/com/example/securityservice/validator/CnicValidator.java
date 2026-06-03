package com.example.securityservice.validator;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

public class CnicValidator implements ConstraintValidator<ValidCnic, String> {
    
    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null) {
            return false;
        }
        return value.matches("^\\d{13}$"); // exactly 13 digits, numeric only, no dashes, no spaces
    }
}
