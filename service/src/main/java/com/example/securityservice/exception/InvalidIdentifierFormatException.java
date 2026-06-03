package com.example.securityservice.exception;

public class InvalidIdentifierFormatException extends RuntimeException {
    public InvalidIdentifierFormatException(String message) {
        super(message);
    }
}
