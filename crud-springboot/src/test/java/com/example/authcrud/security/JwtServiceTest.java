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
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private static final String VALID_TEST_KEY = "k9X2mP7vQ4rT8wZ1bN6cF3hJ5sL0dG2yU4eA8iO1pM7qR9tV";
    private static final String ISSUER = "nexlya-user-management-api";
    private static final String AUDIENCE = "nexlya-api-clients";

    private JwtService createService() {
        return new JwtService(VALID_TEST_KEY, 3600, 86400, ISSUER, AUDIENCE);
    }

    @Test
    void shouldRejectInvalidJwtServiceConfigurations() {
        assertThrows(IllegalStateException.class, () -> new JwtService("   ", 3600, 86400, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService("short-key-under-32-bytes", 3600, 86400, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService("replace-this-with-a-real-random-key-value-12345", 3600, 86400, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 0, 86400, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 90000, 86400, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 3600, 0, ISSUER, AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 3600, 86400, " ", AUDIENCE));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_TEST_KEY, 3600, 86400, ISSUER, " "));
    }

    @Test
    void shouldGenerateAndParseValidTokenWithImmutableUuidSubject() {
        JwtService jwtService = createService();
        UUID publicId = UUID.randomUUID();
        String token = jwtService.generateToken(publicId, 42L, "USER", 3L);

        assertNotNull(token);
        Claims claims = jwtService.parseAndValidateClaims(token);
        assertEquals(publicId, jwtService.extractPublicId(claims));
        assertEquals(42L, jwtService.extractUserId(claims));
        assertEquals("USER", jwtService.extractRole(token));
        assertEquals(3L, jwtService.extractTokenVersion(claims));
    }

    @Test
    void shouldRejectInvalidClaimsWhenGeneratingToken() {
        JwtService jwtService = createService();
        UUID id = UUID.randomUUID();
        assertThrows(IllegalArgumentException.class, () -> jwtService.generateToken(null, 1L, "USER", 0L));
        assertThrows(IllegalArgumentException.class, () -> jwtService.generateToken(id, 0L, "USER", 0L));
        assertThrows(IllegalArgumentException.class, () -> jwtService.generateToken(id, 1L, " ", 0L));
        assertThrows(IllegalArgumentException.class, () -> jwtService.generateToken(id, 1L, "USER", -1L));
    }

    @Test
    void shouldRejectTamperedAndExpiredTokens() {
        JwtService jwtService = createService();
        String token = jwtService.generateToken(UUID.randomUUID(), 42L, "USER", 0L);
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(token + "tampered"));

        SecretKey key = Keys.hmacShaKeyFor(VALID_TEST_KEY.getBytes(StandardCharsets.UTF_8));
        String expiredToken = Jwts.builder()
                .issuer(ISSUER)
                .audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 42L, "role", "USER", "ver", 0L))
                .issuedAt(Date.from(Instant.now().minusSeconds(120)))
                .expiration(Date.from(Instant.now().minusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        assertThrows(ExpiredJwtException.class, () -> jwtService.parseAndValidateClaims(expiredToken));
    }

    @Test
    void shouldRejectMissingExpirationWrongIssuerAudienceOrInvalidSubjectUidVer() {
        JwtService jwtService = createService();
        SecretKey key = Keys.hmacShaKeyFor(VALID_TEST_KEY.getBytes(StandardCharsets.UTF_8));

        // Sem expiration
        String noExp = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(noExp));

        // Issuer inválido
        String wrongIss = Jwts.builder()
                .issuer("other-issuer").audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(wrongIss));

        // Audience inválida
        String wrongAud = Jwts.builder()
                .issuer(ISSUER).audience().add("wrong-aud").and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(wrongAud));

        // Subject legado (e-mail em vez de UUID)
        String legacyEmailSub = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject("usuario@example.com")
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(legacyEmailSub));

        // uid inválido (negativo) e ver ausente
        String badUid = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", -5L, "role", "USER", "ver", 0L))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(badUid));

        String missingVer = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER"))
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(missingVer));

        // Sem issuedAt
        String noIat = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(noIat));

        // Duração acima do limite máximo permitido pela política (86400s)
        Instant now = Instant.now();
        String overMaxDuration = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 0L))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(90000)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(overMaxDuration));

        // uid fracionário e ver fracionário / negativo
        String fractionalUid = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1.5d, "role", "USER", "ver", 0L))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(fractionalUid));

        String fractionalVer = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", 2.5d))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(fractionalVer));

        String negativeVer = Jwts.builder()
                .issuer(ISSUER).audience().add(AUDIENCE).and()
                .subject(UUID.randomUUID().toString())
                .claims(Map.of("uid", 1L, "role", "USER", "ver", -1L))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(60)))
                .signWith(key, Jwts.SIG.HS256).compact();
        assertThrows(JwtException.class, () -> jwtService.parseAndValidateClaims(negativeVer));
    }
}
