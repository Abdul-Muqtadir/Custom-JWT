package com.example.securityservice.controller;

import com.example.securityservice.config.RsaKeyConfig;
import com.example.securityservice.dto.RefreshRequest;
import com.example.securityservice.dto.TokenRequest;
import com.example.securityservice.dto.ValidateRoleRequest;
import com.example.securityservice.service.IdentifierValidatorService;
import com.example.securityservice.service.JwtService;
import com.example.securityservice.service.TokenRevocationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.impl.DefaultClaims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@AutoConfigureMockMvc(addFilters = false) // Ignore security/filters for controller tests
class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private JwtService jwtService;

    @MockitoBean
    private IdentifierValidatorService identifierValidatorService;

    @MockitoBean
    private TokenRevocationService tokenRevocationService;

    @MockitoBean
    private RsaKeyConfig rsaKeyConfig;

    @Autowired
    private ObjectMapper objectMapper;

    private Claims mockClaims;

    @BeforeEach
    void setUp() {
        mockClaims = io.jsonwebtoken.Jwts.claims()
            .subject("user123")
            .add("identifier", "3520212345671")
            .add("identifierType", "CNIC")
            .add("roles", List.of("ROLE_ADMIN"))
            .expiration(new Date(System.currentTimeMillis() + 10000))
            .id("jwt-id")
            .build();
    }

    @Test
    void shouldReturnValidResponseWhenTokenIsValid() throws Exception {
        TokenRequest req = new TokenRequest();
        req.setToken("valid-token");

        when(jwtService.extractAllClaims("valid-token")).thenReturn(mockClaims);
        when(jwtService.isTokenValid(any(Claims.class))).thenReturn(true);

        mockMvc.perform(post("/auth/validate")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.userId").value("user123"))
                .andExpect(jsonPath("$.identifier").value("3520212345671"))
                .andExpect(jsonPath("$.identifierType").value("CNIC"));
    }

    @Test
    void shouldReturnInvalidResponseWhenTokenIsExpired() throws Exception {
        TokenRequest req = new TokenRequest();
        req.setToken("expired-token");

        when(jwtService.extractAllClaims("expired-token")).thenThrow(ExpiredJwtException.class);

        mockMvc.perform(post("/auth/validate")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.reason").value("EXPIRED"));
    }

    @Test
    void shouldReturnOkWhenRoleMatches() throws Exception {
        ValidateRoleRequest req = new ValidateRoleRequest();
        req.setToken("valid-token");
        req.setRequiredRole("ROLE_ADMIN");

        when(jwtService.extractAllClaims("valid-token")).thenReturn(mockClaims);
        when(jwtService.isTokenValid(mockClaims)).thenReturn(true);
        when(jwtService.hasRole(mockClaims, "ROLE_ADMIN")).thenReturn(true);

        mockMvc.perform(post("/auth/validate/role")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk());
    }

    @Test
    void shouldReturnForbiddenWhenRoleDoesNotMatch() throws Exception {
        ValidateRoleRequest req = new ValidateRoleRequest();
        req.setToken("valid-token");
        req.setRequiredRole("ROLE_SUPER_ADMIN");

        when(jwtService.extractAllClaims("valid-token")).thenReturn(mockClaims);
        when(jwtService.isTokenValid(mockClaims)).thenReturn(true);
        when(jwtService.hasRole(mockClaims, "ROLE_SUPER_ADMIN")).thenReturn(false);

        mockMvc.perform(post("/auth/validate/role")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isForbidden());
    }

    @Test
    void shouldReturnNewAccessTokenOnRefresh() throws Exception {
        RefreshRequest req = new RefreshRequest();
        req.setRefreshToken("valid-refresh-token");

        when(jwtService.extractAllClaims("valid-refresh-token")).thenReturn(mockClaims);
        when(jwtService.isTokenValid(mockClaims)).thenReturn(true);
        when(jwtService.generateAccessToken(anyString(), anyString(), anyString(), any())).thenReturn("new-access-token");

        mockMvc.perform(post("/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new-access-token"))
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void shouldValidateIdentifierSuccessfully() throws Exception {
        com.example.securityservice.dto.TaxpayerIdentity req = new com.example.securityservice.dto.TaxpayerIdentity();
        req.setIdentifier("1000012-0");
        req.setType(com.example.securityservice.enums.IdentifierType.NTN);

        when(identifierValidatorService.isValidIdentifier("1000012-0", com.example.securityservice.enums.IdentifierType.NTN)).thenReturn(true);

        mockMvc.perform(post("/auth/identifier/validate")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void shouldFailsValidateIdentifierWhenInvalid() throws Exception {
        com.example.securityservice.dto.TaxpayerIdentity req = new com.example.securityservice.dto.TaxpayerIdentity();
        req.setIdentifier("INVALID");
        req.setType(com.example.securityservice.enums.IdentifierType.CNIC);

        when(identifierValidatorService.isValidIdentifier("INVALID", com.example.securityservice.enums.IdentifierType.CNIC)).thenReturn(false);

        mockMvc.perform(post("/auth/identifier/validate")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.reason").value("Invalid CNIC format"));
    }

    @Test
    void shouldIssueTokenSuccessfully() throws Exception {
        com.example.securityservice.dto.TokenIssueRequest req = new com.example.securityservice.dto.TokenIssueRequest();
        req.setUserId("user123");
        req.setIdentifier("3520212345671");
        req.setIdentifierType(com.example.securityservice.enums.IdentifierType.CNIC);
        req.setRoles(List.of("ROLE_TAXPAYER"));

        when(identifierValidatorService.isValidIdentifier("3520212345671", com.example.securityservice.enums.IdentifierType.CNIC)).thenReturn(true);
        when(jwtService.generateAccessToken("user123", "3520212345671", "CNIC", req.getRoles())).thenReturn("new-access-token");
        when(jwtService.generateRefreshToken("user123", "3520212345671", "CNIC", req.getRoles())).thenReturn("new-refresh-token");

        mockMvc.perform(post("/auth/token/issue")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new-access-token"))
                .andExpect(jsonPath("$.refreshToken").value("new-refresh-token"))
                .andExpect(jsonPath("$.identifierType").value("CNIC"))
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void shouldFailsIssueTokenWhenInvalidFormat() throws Exception {
        com.example.securityservice.dto.TokenIssueRequest req = new com.example.securityservice.dto.TokenIssueRequest();
        req.setUserId("user123");
        req.setIdentifier("INVALID");
        req.setIdentifierType(com.example.securityservice.enums.IdentifierType.CNIC);
        req.setRoles(List.of("ROLE_TAXPAYER"));

        when(identifierValidatorService.isValidIdentifier("INVALID", com.example.securityservice.enums.IdentifierType.CNIC)).thenReturn(false);

        mockMvc.perform(post("/auth/token/issue")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error").value("UNPROCESSABLE_ENTITY"))
                .andExpect(jsonPath("$.message").value("Invalid CNIC format"));
    }
}
