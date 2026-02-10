package com.example.authcrud.interfaces.controller;

import com.example.authcrud.application.dto.UpdateUserRequest;
import com.example.authcrud.application.dto.UserResponse;
import com.example.authcrud.application.service.UserService;
import com.example.authcrud.domain.model.User;
import com.example.authcrud.infrastructure.repository.UserRepository;
import com.example.authcrud.interfaces.exception.UnauthorizedException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * CRUD protegido de usuários.
 */
@RestController
@RequestMapping("/users")
public class UserController {

    private final UserService userService;
    private final UserRepository userRepository;

    public UserController(UserService userService, UserRepository userRepository) {
        this.userService = userService;
        this.userRepository = userRepository;
    }

    @GetMapping("/me")
    public UserResponse me() {
        String email = (String) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        User u = userRepository.findByEmail(email).orElseThrow(() -> new UnauthorizedException("Usuário não autenticado"));
        return userService.toResponse(u);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping
    public List<UserResponse> listAll() {
        return userService.listAll();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/{id}")
    public UserResponse getById(@PathVariable Long id) {
        return userService.findById(id);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PutMapping("/{id}")
    public UserResponse update(@PathVariable Long id, @Valid @RequestBody UpdateUserRequest req) {
        return userService.update(id, req);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        userService.delete(id);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PatchMapping("/{id}/password")
    public void changePassword(
            @PathVariable Long id,
            @RequestBody @NotBlank(message = "Senha é obrigatória") @Size(min = 6, max = 64) String newPassword
    ) {
        userService.changePassword(id, newPassword);
    }
}
