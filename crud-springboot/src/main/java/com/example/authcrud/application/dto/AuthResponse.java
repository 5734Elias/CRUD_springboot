package com.example.authcrud.application.dto;

/**
 * Resposta padrão de autenticação: token + usuário.
 */
public record AuthResponse(
        String token,
        UserResponse user
) {}
