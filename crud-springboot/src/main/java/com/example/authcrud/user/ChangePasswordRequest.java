package com.example.authcrud.user;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequest(
        @NotBlank(message = "Senha atual é obrigatória")
        @Size(max = 128, message = "Senha atual excede o limite máximo")
        String currentPassword,

        @NotBlank(message = "Nova senha é obrigatória")
        @Size(min = 8, max = 64, message = "Nova senha deve ter entre 8 e 64 caracteres")
        String newPassword
) {}
