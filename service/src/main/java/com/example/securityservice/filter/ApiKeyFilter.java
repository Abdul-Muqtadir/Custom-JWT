package com.example.securityservice.filter;

import com.example.securityservice.dto.ErrorResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.List;

@Component
public class ApiKeyFilter extends OncePerRequestFilter {

    @Value("${security.service.api-key}")
    private String configuredApiKey;

    private static final String API_KEY_HEADER = "X-Service-Key";
    
    // Exact paths requiring the API Key
    private static final List<String> PROTECTED_PATHS = List.of(
            "/auth/validate",
            "/auth/validate/role",
            "/auth/public-key"
    );

    private final ObjectMapper objectMapper;

    public ApiKeyFilter() {
        this.objectMapper = new ObjectMapper();
        this.objectMapper.registerModule(new JavaTimeModule());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String requestUri = request.getRequestURI();
        
        if (requiresApiKey(requestUri)) {
            String apiKey = request.getHeader(API_KEY_HEADER);

            if (apiKey == null || !apiKey.equals(configuredApiKey)) {
                sendForbiddenError(response, "Missing or invalid API key");
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private boolean requiresApiKey(String uri) {
        return PROTECTED_PATHS.contains(uri);
    }

    private void sendForbiddenError(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ErrorResponse errorResponse = ErrorResponse.builder()
                .error("FORBIDDEN")
                .message(message)
                .timestamp(Instant.now())
                .build();

        response.getWriter().write(objectMapper.writeValueAsString(errorResponse));
        response.getWriter().flush();
    }
}
