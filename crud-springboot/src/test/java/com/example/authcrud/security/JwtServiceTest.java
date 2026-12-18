package com.example.authcrud.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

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
    void shouldGenerateAndParseValidTokenWithVersion() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        String token = jwtService.generateToken(42L, "usuario@example.com", "USER", 3L);

        assertNotNull(token);
        Claims claims = jwtService.parseAndValidateClaims(token);
        assertEquals("usuario@example.com", claims.getSubject());
        assertEquals("USER", jwtService.extractRole(token));
        assertEquals(3L, jwtService.extractTokenVersion(claims));
    }

    @Test
    void shouldRejectTamperedToken() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        String token = jwtService.generateToken(42L, "usuario@example.com", "USER", 0L);

        assertThrows(JwtException.class, () -> jwtService.extractEmail(token + "tampered"));
    }

    @Test
    void shouldRejectExpiredToken() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        SecretKey key = Keys.hmacShaKeyFor(VALID_TEST_KEY.getBytes(StandardCharsets.UTF_8));
        String expiredToken = Jwts.builder()
                .subject("usuario@example.com")
                .claims(Map.of("uid", 42L, "role", "USER", "ver", 0L))
                .issuedAt(Date.from(Instant.now().minusSeconds(120)))
                .expiration(Date.from(Instant.now().minusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        assertThrows(ExpiredJwtException.class, () -> jwtService.parseAndValidateClaims(expiredToken));
    }

    @Test
    void shouldRejectTokenWithoutSubject() {
        JwtService jwtService = new JwtService(VALID_TEST_KEY, 3600);
        SecretKey key = Keys.hmacShaKeyFor(VALID_TEST_KEY.getBytes(StandardCharsets.UTF_8));
        String noSubToken = Jwts.builder()
                .claims(Map.of("uid", 42L, "role", "USER", "ver", 0L))
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(noSubToken));
    }
}
