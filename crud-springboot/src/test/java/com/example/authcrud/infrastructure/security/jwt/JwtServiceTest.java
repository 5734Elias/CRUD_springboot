package com.example.authcrud.infrastructure.security.jwt;

import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private static final String VALID_TEST_KEY = "k9X2mP7vQ4rT8wZ1bN6cF3hJ5sL0dG2yU4eA8iO1pM7qR9tV";

    @Test
    void shouldRejectBlankSecret() {
        assertThrows(IllegalStateException.class, () -> new JwtService("   ", 3600));
    }

    @Test
    void shouldRejectShortSecret() {
        assertThrows(IllegalStateException.class, () -> new JwtService("short-key-under-32-bytes", 3600));
    }

    @Test
    void shouldRejectInsecurePlaceholderSecret() {
        assertThrows(IllegalStateException.class, () -> new JwtService("replace-this-with-a-real-random-key-value-12345", 3600));
    }

    @Test
    void shouldRejectNonPositiveExpiration() {
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 0));
    }

    @Test
    void shouldGenerateAndParseValidToken() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        String token = jwtService.generateToken(42L, "usuario@example.com", "USER");

        assertNotNull(token);
        assertEquals("usuario@example.com", jwtService.extractEmail(token));
        assertEquals("USER", jwtService.extractRole(token));
    }

    @Test
    void shouldRejectTamperedToken() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        String token = jwtService.generateToken(42L, "usuario@example.com", "USER");

        assertThrows(JwtException.class, () -> jwtService.extractEmail(token + "tampered"));
    }
}
