package com.example.authcrud.user;

import jakarta.validation.constraints.NotNull;

public record UpdateStatusRequest(
        @NotNull(message = "Status active é obrigatório")
        Boolean active
) {}
