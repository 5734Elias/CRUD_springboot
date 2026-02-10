package com.example.authcrud.interfaces.exception;

import java.time.Instant;
import java.util.Map;

/**
 * Modelo padrão de erro para a API.
 */
public record ApiError(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path,
        Map<String, String> fieldErrors
) {}
