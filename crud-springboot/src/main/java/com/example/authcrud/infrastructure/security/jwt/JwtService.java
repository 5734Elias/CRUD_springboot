package com.example.authcrud.infrastructure.security.jwt;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Serviço JWT com validação obrigatória de segredo na inicialização:
 * - rejeita segredos ausentes, curtos (< 32 bytes) ou placeholders inseguros
 * - gera token HS256 e extrai claims via JJWT 0.12.x
 */
@Service
public class JwtService {

    private static final int MIN_SECRET_BYTES = 32;
    private static final List<String> INSECURE_PATTERNS = List.of(
            "changeme", "default", "replace", "example", "sua-chave", "your-secret", "minha-chave", "troque-em-prod"
    );

    private final SecretKey key;
    private final long expirationSeconds;

    public JwtService(@Value("${app.jwt.secret}") String secret,
                      @Value("${app.jwt.expiration-seconds}") long expirationSeconds) {
        validateConfiguration(secret, expirationSeconds);
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationSeconds = expirationSeconds;
    }

    private static void validateConfiguration(String secret, long expirationSeconds) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("APP_JWT_SECRET é obrigatório e não pode estar vazio.");
        }
        if (secret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("APP_JWT_SECRET deve possuir pelo menos 32 bytes para HS256.");
        }
        String normalized = secret.toLowerCase(Locale.ROOT);
        for (String pattern : INSECURE_PATTERNS) {
            if (normalized.contains(pattern)) {
                throw new IllegalStateException("APP_JWT_SECRET contém valor placeholder inseguro. Defina um segredo aleatório forte.");
            }
        }
        if (expirationSeconds <= 0) {
            throw new IllegalStateException("app.jwt.expiration-seconds deve ser maior que zero.");
        }
    }

    public String generateToken(Long userId, String email, String role) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(expirationSeconds);

        return Jwts.builder()
                .subject(email)
                .claims(Map.of("uid", userId, "role", role))
                .issuedAt(Date.from(now))
                .expiration(Date.from(exp))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    public String extractEmail(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
    }

    public String extractRole(String token) {
        Object role = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .get("role");
        return role == null ? null : role.toString();
    }
}
