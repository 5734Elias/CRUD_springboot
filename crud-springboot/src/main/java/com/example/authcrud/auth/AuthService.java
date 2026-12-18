package com.example.authcrud.auth;

import com.example.authcrud.common.EmailNormalizer;
import com.example.authcrud.exception.ConflictException;
import com.example.authcrud.exception.ForbiddenException;
import com.example.authcrud.exception.UnauthorizedException;
import com.example.authcrud.security.JwtService;
import com.example.authcrud.user.Role;
import com.example.authcrud.user.User;
import com.example.authcrud.user.UserRepository;
import com.example.authcrud.user.UserService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Serviço de autenticação (registro público com Role.USER e login com verificação de status).
 */
@Service
public class AuthService {

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final UserService userService;

    public AuthService(
            UserRepository repository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            UserService userService
    ) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.userService = userService;
    }

    @Transactional
    public AuthResponse register(RegisterRequest req) {
        String normalizedEmail = EmailNormalizer.normalize(req.email());
        if (repository.existsByEmail(normalizedEmail)) {
            throw new ConflictException("E-mail já cadastrado");
        }

        String hash = passwordEncoder.encode(req.password());
        User saved = repository.save(new User(req.name().trim(), normalizedEmail, hash, Role.USER));

        String token = jwtService.generateToken(
                saved.getId(),
                saved.getEmail(),
                saved.getRole().name(),
                saved.getTokenVersion()
        );
        return new AuthResponse(token, userService.toResponse(saved));
    }

    @Transactional(readOnly = true)
    public AuthResponse login(LoginRequest req) {
        String normalizedEmail = EmailNormalizer.normalize(req.email());
        User u = repository.findByEmail(normalizedEmail)
                .orElseThrow(() -> new UnauthorizedException("Credenciais inválidas"));

        if (!passwordEncoder.matches(req.password(), u.getPasswordHash())) {
            throw new UnauthorizedException("Credenciais inválidas");
        }

        if (!u.isActive()) {
            throw new ForbiddenException("Conta desativada");
        }

        String token = jwtService.generateToken(
                u.getId(),
                u.getEmail(),
                u.getRole().name(),
                u.getTokenVersion()
        );
        return new AuthResponse(token, userService.toResponse(u));
    }
}
