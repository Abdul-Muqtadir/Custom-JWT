package com.example.securityservice.filter;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import jakarta.servlet.ServletException;
import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;

@ExtendWith(MockitoExtension.class)
class ApiKeyFilterTest {

    @InjectMocks
    private ApiKeyFilter apiKeyFilter;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(apiKeyFilter, "configuredApiKey", "secret-key");
    }

    @Test
    void shouldBlockProtectedEndpointIfNoApiKey() throws ServletException, IOException {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/auth/validate");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain filterChain = new MockFilterChain();

        apiKeyFilter.doFilter(request, response, filterChain);

        assertEquals(403, response.getStatus());
    }
    
    @Test
    void shouldBlockProtectedEndpointIfWrongApiKey() throws ServletException, IOException {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/auth/validate/role");
        request.addHeader("X-Service-Key", "wrong-key");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain filterChain = new MockFilterChain();

        apiKeyFilter.doFilter(request, response, filterChain);

        assertEquals(403, response.getStatus());
    }

    @Test
    void shouldAllowProtectedEndpointIfValidApiKey() throws ServletException, IOException {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/auth/public-key");
        request.addHeader("X-Service-Key", "secret-key");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain filterChain = new MockFilterChain();

        apiKeyFilter.doFilter(request, response, filterChain);

        assertEquals(200, response.getStatus()); // because it continues the filter chain (status remains 200)
    }

    @Test
    void shouldAllowUnprotectedEndpointWithoutApiKey() throws ServletException, IOException {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/auth/refresh");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain filterChain = new MockFilterChain();

        apiKeyFilter.doFilter(request, response, filterChain);

        assertEquals(200, response.getStatus());
    }
}
