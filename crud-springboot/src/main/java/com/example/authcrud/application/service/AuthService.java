package com.example.authcrud.application.service;

import com.example.authcrud.application.dto.AuthResponse;
import com.example.authcrud.application.dto.LoginRequest;
import com.example.authcrud.application.dto.RegisterRequest;
import com.example.authcrud.application.dto.UserResponse;
import com.example.authcrud.domain.model.User;
import com.example.authcrud.domain.model.enums.Role;
import com.example.authcrud.infrastructure.repository.UserRepository;
import com.example.authcrud.infrastructure.security.jwt.JwtService;
import com.example.authcrud.interfaces.exception.BadRequestException;
import com.example.authcrud.interfaces.exception.UnauthorizedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Service de autenticação (registro + login) com JWT.
 */
@Service
public class AuthService {

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final UserService userService;

    public AuthService(UserRepository repository, PasswordEncoder passwordEncoder, JwtService jwtService, UserService userService) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.userService = userService;
    }

    public AuthResponse register(RegisterRequest req) {
        if (repository.existsByEmail(req.email())) {
            throw new BadRequestException("E-mail já cadastrado");
        }

        String hash = passwordEncoder.encode(req.password());
        User saved = repository.save(new User(req.name(), req.email(), hash, Role.USER));

        String token = jwtService.generateToken(saved.getId(), saved.getEmail(), saved.getRole().name());
        UserResponse user = userService.toResponse(saved);

        return new AuthResponse(token, user);
    }

    public AuthResponse login(LoginRequest req) {
        User u = repository.findByEmail(req.email()).orElseThrow(() -> new UnauthorizedException("Credenciais inválidas"));

        if (!passwordEncoder.matches(req.password(), u.getPasswordHash())) {
            throw new UnauthorizedException("Credenciais inválidas");
        }

        String token = jwtService.generateToken(u.getId(), u.getEmail(), u.getRole().name());
        return new AuthResponse(token, userService.toResponse(u));
    }
}
