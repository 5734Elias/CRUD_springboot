package com.example.authcrud.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank(message = "E-mail é obrigatório")
        @Email(message = "E-mail inválido")
        @Size(max = 160, message = "E-mail excede o limite máximo")
        String email,

        @NotBlank(message = "Senha é obrigatória")
        @Size(max = 128, message = "Senha excede o limite máximo")
        String password
) {}
