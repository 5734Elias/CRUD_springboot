package com.example.authcrud.config;

import com.example.authcrud.user.Role;
import com.example.authcrud.user.User;
import com.example.authcrud.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class AdminBootstrapRunnerTest {

    @Test
    void shouldCreateAdminIdempotentlyAndSkipWhenAlreadyExists() {
        UserRepository repo = mock(UserRepository.class);
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
        when(repo.existsByEmail("admin.boot@example.com")).thenReturn(false).thenReturn(true);

        AdminBootstrapRunner runner = new AdminBootstrapRunner(
                repo, encoder, "Admin Inicial", "admin.boot@example.com", "AdminPass123!"
        );

        runner.run(new DefaultApplicationArguments());
        runner.run(new DefaultApplicationArguments());

        verify(repo, times(1)).save(argThat(u ->
                u.getEmail().equals("admin.boot@example.com")
                        && u.getRole() == Role.ADMIN
                        && u.isActive()
                        && encoder.matches("AdminPass123!", u.getPasswordHash())
        ));
    }

    @Test
    void shouldRejectBlankOrWeakBootstrapCredentials() {
        UserRepository repo = mock(UserRepository.class);
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

        AdminBootstrapRunner missingFields = new AdminBootstrapRunner(repo, encoder, "", "a@b.com", "AdminPass123!");
        assertThrows(IllegalStateException.class, () -> missingFields.run(new DefaultApplicationArguments()));

        AdminBootstrapRunner weakPass = new AdminBootstrapRunner(repo, encoder, "Admin", "a@b.com", "123");
        assertThrows(IllegalStateException.class, () -> weakPass.run(new DefaultApplicationArguments()));
    }
}
