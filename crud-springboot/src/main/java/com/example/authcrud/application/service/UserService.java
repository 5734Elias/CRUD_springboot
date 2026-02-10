package com.example.authcrud.application.service;

import com.example.authcrud.application.dto.UpdateUserRequest;
import com.example.authcrud.application.dto.UserResponse;
import com.example.authcrud.domain.model.User;
import com.example.authcrud.infrastructure.repository.UserRepository;
import com.example.authcrud.interfaces.exception.BadRequestException;
import com.example.authcrud.interfaces.exception.NotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Service do CRUD de usuários.
 */
@Service
public class UserService {

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository repository, PasswordEncoder passwordEncoder) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
    }

    public UserResponse toResponse(User u) {
        return new UserResponse(u.getId(), u.getName(), u.getEmail(), u.getRole(), u.getCreatedAt());
    }

    public List<UserResponse> listAll() {
        return repository.findAll().stream().map(this::toResponse).toList();
    }

    public UserResponse findById(Long id) {
        User u = repository.findById(id).orElseThrow(() -> new NotFoundException("Usuário não encontrado"));
        return toResponse(u);
    }

    public User getEntityByEmail(String email) {
        return repository.findByEmail(email).orElseThrow(() -> new NotFoundException("Usuário não encontrado"));
    }

    public UserResponse update(Long id, UpdateUserRequest req) {
        User u = repository.findById(id).orElseThrow(() -> new NotFoundException("Usuário não encontrado"));

        if (!u.getEmail().equalsIgnoreCase(req.email()) && repository.existsByEmail(req.email())) {
            throw new BadRequestException("Já existe um usuário com este e-mail");
        }

        u.setName(req.name());
        u.setEmail(req.email());
        u.setRole(req.role());

        return toResponse(repository.save(u));
    }

    public void delete(Long id) {
        if (!repository.existsById(id)) {
            throw new NotFoundException("Usuário não encontrado");
        }
        repository.deleteById(id);
    }

    public void changePassword(Long id, String newPassword) {
        User u = repository.findById(id).orElseThrow(() -> new NotFoundException("Usuário não encontrado"));
        u.setPasswordHash(passwordEncoder.encode(newPassword));
        repository.save(u);
    }
}
