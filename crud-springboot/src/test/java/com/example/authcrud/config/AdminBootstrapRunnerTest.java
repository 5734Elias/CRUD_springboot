package com.example.authcrud.config;

import com.example.authcrud.user.Role;
import com.example.authcrud.user.User;
import com.example.authcrud.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:bootstrap_test_db;DB_CLOSE_DELAY=-1",
        "app.jwt.secret=k9X2mP7vQ4rT8wZ1bN6cF3hJ5sL0dG2yU4eA8iO1pM7qR9tV",
        "app.jwt.expiration-seconds=3600",
        "app.bootstrap.admin.enabled=false"
})
class AdminBootstrapRunnerTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void shouldCreateAdminIdempotentlyAndSkipWhenAlreadyExists() {
        AdminBootstrapRunner runner = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager,
                "Admin Inicial", "admin.boot.single@example.com", "AdminPass123!"
        );

        runner.run(new DefaultApplicationArguments());
        runner.run(new DefaultApplicationArguments());

        User saved = userRepository.findByEmail("admin.boot.single@example.com").orElseThrow();
        assertEquals(Role.ADMIN, saved.getRole());
        assertTrue(saved.isActive());
        assertTrue(passwordEncoder.matches("AdminPass123!", saved.getPasswordHash()));

        userRepository.delete(saved);
    }

    @Test
    void shouldRejectInvalidConfigPreExistingUserAndInactiveAdmin() {
        AdminBootstrapRunner missingFields = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager, "", "a@b.com", "AdminPass123!"
        );
        assertThrows(IllegalStateException.class, () -> missingFields.run(new DefaultApplicationArguments()));

        AdminBootstrapRunner badEmail = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager, "Admin", "invalid-email", "AdminPass123!"
        );
        assertThrows(IllegalStateException.class, () -> badEmail.run(new DefaultApplicationArguments()));

        AdminBootstrapRunner over72Bytes = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager, "Admin", "a@b.com", "A".repeat(73)
        );
        assertThrows(IllegalStateException.class, () -> over72Bytes.run(new DefaultApplicationArguments()));

        // Usuário comum preexistente não pode ser promovido automaticamente
        User normalUser = userRepository.save(new User(
                "Normal", "boot.user@example.com", passwordEncoder.encode("Password123!"), Role.USER
        ));
        AdminBootstrapRunner userConflict = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager,
                "Admin", "boot.user@example.com", "AdminPass123!"
        );
        assertThrows(IllegalStateException.class, () -> userConflict.run(new DefaultApplicationArguments()));
        assertEquals(Role.USER, userRepository.findByEmail("boot.user@example.com").orElseThrow().getRole());
        userRepository.delete(normalUser);

        // Administrador inativo preexistente deve falhar de forma segura
        User inactiveAdmin = new User(
                "Inactive Admin", "boot.inactive@example.com", passwordEncoder.encode("Password123!"), Role.ADMIN
        );
        inactiveAdmin.setActive(false);
        inactiveAdmin = userRepository.save(inactiveAdmin);
        AdminBootstrapRunner inactiveConflict = new AdminBootstrapRunner(
                userRepository, passwordEncoder, transactionManager,
                "Inactive Admin", "boot.inactive@example.com", "AdminPass123!"
        );
        assertThrows(IllegalStateException.class, () -> inactiveConflict.run(new DefaultApplicationArguments()));
        userRepository.delete(inactiveAdmin);
    }

    @Test
    void shouldHandleConcurrentBootstrapWithSameAndDifferentEmailsSafely() throws Exception {
        int threads = 4;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        for (int i = 0; i < threads; i++) {
            final String email = (i % 2 == 0)
                    ? "admin.race.one@example.com"
                    : "admin.race.two@example.com";
            futures.add(pool.submit(() -> {
                startGate.await();
                AdminBootstrapRunner runner = new AdminBootstrapRunner(
                        userRepository, passwordEncoder, transactionManager,
                        "Admin Race", email, "AdminPass123!"
                );
                runner.run(new DefaultApplicationArguments());
                return null;
            }));
        }

        startGate.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        pool.shutdown();

        long activeAdmins = userRepository.countByRoleAndActiveTrue(Role.ADMIN);
        assertEquals(1L, activeAdmins);

        userRepository.findAll().stream()
                .filter(u -> u.getEmail().startsWith("admin.race."))
                .forEach(userRepository::delete);
    }
}
