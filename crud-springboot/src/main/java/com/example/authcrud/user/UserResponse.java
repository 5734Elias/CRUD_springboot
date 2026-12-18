package com.example.authcrud.user;

import java.time.Instant;
import java.util.UUID;

/**
 * DTO de saída de usuário (nunca expõe passwordHash ou tokenVersion).
 */
public record UserResponse(
        Long id,
        UUID publicId,
        String name,
        String email,
        Role role,
        boolean active,
        Instant createdAt,
        Instant updatedAt
) {}
