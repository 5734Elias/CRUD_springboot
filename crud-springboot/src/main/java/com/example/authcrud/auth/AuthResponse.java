package com.example.authcrud.auth;

import com.example.authcrud.user.UserResponse;

public record AuthResponse(
        String token,
        UserResponse user
) {}
