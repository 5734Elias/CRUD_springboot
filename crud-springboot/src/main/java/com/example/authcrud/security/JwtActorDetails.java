package com.example.authcrud.security;

import java.util.UUID;

public record JwtActorDetails(UUID publicId, long tokenVersion) {}
