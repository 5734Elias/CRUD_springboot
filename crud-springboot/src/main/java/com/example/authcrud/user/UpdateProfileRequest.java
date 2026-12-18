package com.example.authcrud.user;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * DTO para atualização do próprio perfil (restringe campos editáveis e previne mass assignment).
 */
public record UpdateProfileRequest(
        @NotBlank(message = "Nome é obrigatório")
        @Size(min = 2, max = 120, message = "Nome deve ter entre 2 e 120 caracteres")
        String name
) {}
