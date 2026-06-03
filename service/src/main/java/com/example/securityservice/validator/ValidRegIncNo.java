package com.example.securityservice.validator;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import java.lang.annotation.*;

@Documented
@Constraint(validatedBy = RegIncNoValidator.class)
@Target({ElementType.METHOD, ElementType.FIELD, ElementType.ANNOTATION_TYPE, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidRegIncNo {
    String message() default "Invalid REG_INC_NO format";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
