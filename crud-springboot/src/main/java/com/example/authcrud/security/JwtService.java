package com.example.authcrud.security;

import com.example.authcrud.user.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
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
import java.util.UUID;

/**
 * Serviço JWT com identidade imutável (UUID publicId no subject),
 * validação estrita de issuer, audience, expiração, algoritmo HS256, uid e ver (tokenVersion).
 */
@Service
public class JwtService {

    private static final int MIN_SECRET_BYTES = 32;
    private static final List<String> INSECURE_PATTERNS = List.of(
            "changeme", "default", "replace", "example", "sua-chave", "your-secret", "minha-chave", "troque-em-prod"
    );

    private final SecretKey key;
    private final long expirationSeconds;
    private final String issuer;
    private final String audience;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.expiration-seconds}") long expirationSeconds,
            @Value("${app.jwt.max-expiration-seconds:86400}") long maxExpirationSeconds,
            @Value("${app.jwt.issuer:nexlya-user-management-api}") String issuer,
            @Value("${app.jwt.audience:nexlya-api-clients}") String audience
    ) {
        validateConfiguration(secret, expirationSeconds, maxExpirationSeconds, issuer, audience);
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationSeconds = expirationSeconds;
        this.issuer = issuer.trim();
        this.audience = audience.trim();
    }

    private static void validateConfiguration(
            String secret,
            long expirationSeconds,
            long maxExpirationSeconds,
            String issuer,
            String audience
    ) {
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
        if (maxExpirationSeconds <= 0) {
            throw new IllegalStateException("app.jwt.max-expiration-seconds deve ser maior que zero.");
        }
        if (expirationSeconds <= 0 || expirationSeconds > maxExpirationSeconds) {
            throw new IllegalStateException("app.jwt.expiration-seconds deve estar entre 1 e " + maxExpirationSeconds + " segundos.");
        }
        if (issuer == null || issuer.isBlank() || audience == null || audience.isBlank()) {
            throw new IllegalStateException("app.jwt.issuer e app.jwt.audience são obrigatórios.");
        }
    }

    public String generateToken(User user) {
        return generateToken(user.getPublicId(), user.getId(), user.getRole().name(), user.getTokenVersion());
    }

    public String generateToken(UUID publicId, Long userId, String role, long tokenVersion) {
        if (publicId == null || userId == null || userId <= 0 || role == null || role.isBlank() || tokenVersion < 0) {
            throw new IllegalArgumentException("Claims obrigatórias inválidas para geração do JWT.");
        }
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(expirationSeconds);

        return Jwts.builder()
                .issuer(issuer)
                .audience().add(audience).and()
                .subject(publicId.toString())
                .claims(Map.of("uid", userId, "role", role, "ver", tokenVersion))
                .issuedAt(Date.from(now))
                .expiration(Date.from(exp))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    public Claims parseAndValidateClaims(String token) {
        Jws<Claims> jws = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(issuer)
                .requireAudience(audience)
                .build()
                .parseSignedClaims(token);

        String alg = jws.getHeader().getAlgorithm();
        if (!"HS256".equals(alg)) {
            throw new JwtException("Algoritmo JWT não permitido");
        }

        Claims claims = jws.getPayload();
        if (claims.getExpiration() == null) {
            throw new JwtException("Claim expiration ausente");
        }
        extractPublicId(claims);
        extractUserId(claims);
        extractTokenVersion(claims);
        return claims;
    }

    public UUID extractPublicId(Claims claims) {
        String sub = claims.getSubject();
        if (sub == null || sub.isBlank()) {
            throw new JwtException("Claim subject ausente");
        }
        try {
            return UUID.fromString(sub);
        } catch (IllegalArgumentException ex) {
            throw new JwtException("Claim subject inválida (UUID esperado)", ex);
        }
    }

    public Long extractUserId(Claims claims) {
        Object uid = claims.get("uid");
        if (uid instanceof Number n && n.longValue() > 0) {
            return n.longValue();
        }
        throw new JwtException("Claim uid ausente ou inválida");
    }

    public Long extractTokenVersion(Claims claims) {
        Object ver = claims.get("ver");
        if (ver instanceof Number n && n.longValue() >= 0) {
            return n.longValue();
        }
        throw new JwtException("Claim ver ausente ou inválida");
    }

    public String extractRole(String token) {
        Object role = parseAndValidateClaims(token).get("role");
        return role == null ? null : role.toString();
    }
}
