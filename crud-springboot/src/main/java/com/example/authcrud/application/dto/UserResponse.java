package com.example.authcrud.application.dto;

import com.example.authcrud.domain.model.enums.Role;

import java.time.Instant;

/**
 * DTO de saída (não expõe passwordHash).
 */
public record UserResponse(
        Long id,
        String name,
        String email,
        Role role,
        Instant createdAt
) {}
