package com.example.authcrud.user;

import jakarta.validation.constraints.NotNull;

public record UpdateRoleRequest(
        @NotNull(message = "Role é obrigatória")
        Role role
) {}
