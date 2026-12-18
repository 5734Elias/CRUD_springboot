package com.example.authcrud.user;

import java.time.Instant;

/**
 * DTO de saída de usuário (nunca expõe passwordHash ou tokenVersion).
 */
public record UserResponse(
        Long id,
        String name,
        String email,
        Role role,
        boolean active,
        Instant createdAt,
        Instant updatedAt
) {}
