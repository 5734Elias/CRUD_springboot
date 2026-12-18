package com.example.authcrud.user;

import com.example.authcrud.exception.ConflictException;
import com.example.authcrud.exception.NotFoundException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:concurrency_test_db;DB_CLOSE_DELAY=-1",
        "app.jwt.secret=k9X2mP7vQ4rT8wZ1bN6cF3hJ5sL0dG2yU4eA8iO1pM7qR9tV",
        "app.jwt.expiration-seconds=3600",
        "app.bootstrap.admin.enabled=false"
})
class ConcurrencyIntegrationTest {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private UserService userService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void shouldDetectConcurrentOptimisticUpdateOnSameUserWithoutSilentOverwrite() throws Exception {
        User created = userRepository.save(new User(
                "Optimistic User", "opt.lock@example.com", passwordEncoder.encode("Password123!"), Role.USER
        ));
        Long userId = created.getId();

        CyclicBarrier barrier = new CyclicBarrier(2);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger conflictCount = new AtomicInteger(0);

        Callable<Void> task1 = () -> {
            TransactionTemplate tx = new TransactionTemplate(transactionManager);
            try {
                tx.executeWithoutResult(status -> {
                    User u = userRepository.findById(userId).orElseThrow();
                    awaitBarrier(barrier);
                    u.setName("Update One");
                    userRepository.saveAndFlush(u);
                });
                successCount.incrementAndGet();
            } catch (OptimisticLockingFailureException ex) {
                conflictCount.incrementAndGet();
            }
            return null;
        };

        Callable<Void> task2 = () -> {
            TransactionTemplate tx = new TransactionTemplate(transactionManager);
            try {
                tx.executeWithoutResult(status -> {
                    User u = userRepository.findById(userId).orElseThrow();
                    awaitBarrier(barrier);
                    u.setName("Update Two");
                    userRepository.saveAndFlush(u);
                });
                successCount.incrementAndGet();
            } catch (OptimisticLockingFailureException ex) {
                conflictCount.incrementAndGet();
            }
            return null;
        };

        Future<Void> f1 = pool.submit(task1);
        Future<Void> f2 = pool.submit(task2);
        f1.get(10, TimeUnit.SECONDS);
        f2.get(10, TimeUnit.SECONDS);
        pool.shutdown();

        assertEquals(1, successCount.get());
        assertEquals(1, conflictCount.get());
        userRepository.deleteById(userId);
    }

    @Test
    void shouldProtectLastActiveAdminUnderConcurrentDemoteDeactivateAndDelete() throws Exception {
        // Garante exatamente 1 admin ativo para o teste
        userRepository.findAll().stream()
                .filter(u -> u.getRole() == Role.ADMIN)
                .forEach(userRepository::delete);

        User soleAdmin = userRepository.save(new User(
                "Sole Admin", "sole.admin@example.com", passwordEncoder.encode("AdminPass123!"), Role.ADMIN
        ));
        Long adminId = soleAdmin.getId();

        int threads = 3;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();

        results.add(pool.submit(() -> {
            startGate.await();
            try {
                userService.updateRole(adminId, Role.USER);
                return true;
            } catch (ConflictException ex) {
                return false;
            }
        }));
        results.add(pool.submit(() -> {
            startGate.await();
            try {
                userService.updateStatus(adminId, false);
                return true;
            } catch (ConflictException ex) {
                return false;
            }
        }));
        results.add(pool.submit(() -> {
            startGate.await();
            try {
                userService.delete(adminId);
                return true;
            } catch (ConflictException ex) {
                return false;
            }
        }));

        startGate.countDown();
        for (Future<Boolean> f : results) {
            assertFalse(f.get(10, TimeUnit.SECONDS), "Nenhuma operação deveria remover o último ADMIN ativo");
        }
        pool.shutdown();

        assertEquals(1L, userRepository.countByRoleAndActiveTrue(Role.ADMIN));
        userRepository.deleteById(adminId);
    }

    @Test
    void shouldNotRestoreOldTokenVersionOrRevokedPrivilegeUnderConcurrentPasswordAndRoleUpdates() throws Exception {
        User target = userRepository.save(new User(
                "Concurrent Target", "concurrent.target@example.com", passwordEncoder.encode("Password123!"), Role.ADMIN
        ));
        User extraAdmin = userRepository.save(new User(
                "Backup Admin", "backup.admin@example.com", passwordEncoder.encode("Password123!"), Role.ADMIN
        ));

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch startGate = new CountDownLatch(1);

        Future<Boolean> pwdFuture = pool.submit(() -> {
            startGate.await();
            try {
                userService.changeOwnPassword(target.getPublicId(), new ChangePasswordRequest("Password123!", "NewPass123!"));
                return true;
            } catch (OptimisticLockingFailureException ex) {
                return false;
            }
        });
        Future<Boolean> roleFuture = pool.submit(() -> {
            startGate.await();
            try {
                userService.updateRole(target.getId(), Role.USER);
                return true;
            } catch (OptimisticLockingFailureException ex) {
                return false;
            }
        });

        startGate.countDown();
        boolean pwdOk = pwdFuture.get(10, TimeUnit.SECONDS);
        boolean roleOk = roleFuture.get(10, TimeUnit.SECONDS);
        pool.shutdown();

        assertTrue(pwdOk || roleOk, "Pelo menos uma operação concorrente deve ser concluída");
        User reloaded = userRepository.findById(target.getId()).orElseThrow();
        assertTrue(reloaded.getTokenVersion() >= 1L);
        if (roleOk) {
            assertEquals(Role.USER, reloaded.getRole());
        }
        if (pwdOk) {
            assertTrue(passwordEncoder.matches("NewPass123!", reloaded.getPasswordHash()));
        }

        userRepository.deleteById(target.getId());
        userRepository.deleteById(extraAdmin.getId());
    }

    @Test
    void shouldPreserveAtLeastOneActiveAdminWhenTwoAdminsAreTargetedConcurrently() throws Exception {
        userRepository.findAll().stream()
                .filter(u -> u.getRole() == Role.ADMIN)
                .forEach(userRepository::delete);

        User admin1 = userRepository.save(new User(
                "Admin Um", "two.admin1@example.com", passwordEncoder.encode("AdminPass123!"), Role.ADMIN
        ));
        User admin2 = userRepository.save(new User(
                "Admin Dois", "two.admin2@example.com", passwordEncoder.encode("AdminPass123!"), Role.ADMIN
        ));
        Long id1 = admin1.getId();
        Long id2 = admin2.getId();

        ExecutorService pool = Executors.newFixedThreadPool(4);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        futures.add(pool.submit(() -> {
            startGate.await();
            try { userService.updateRole(id1, Role.USER); } catch (ConflictException | OptimisticLockingFailureException | NotFoundException ignored) {}
            return null;
        }));
        futures.add(pool.submit(() -> {
            startGate.await();
            try { userService.updateStatus(id2, false); } catch (ConflictException | OptimisticLockingFailureException | NotFoundException ignored) {}
            return null;
        }));
        futures.add(pool.submit(() -> {
            startGate.await();
            try { userService.delete(id1); } catch (ConflictException | OptimisticLockingFailureException | NotFoundException ignored) {}
            return null;
        }));
        futures.add(pool.submit(() -> {
            startGate.await();
            try { userService.delete(id2); } catch (ConflictException | OptimisticLockingFailureException | NotFoundException ignored) {}
            return null;
        }));

        startGate.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        pool.shutdown();

        long remainingActiveAdmins = userRepository.countByRoleAndActiveTrue(Role.ADMIN);
        assertTrue(remainingActiveAdmins >= 1L, "Pelo menos 1 ADMIN ativo deve permanecer após operações simultâneas");

        userRepository.findAll().stream()
                .filter(u -> u.getEmail().startsWith("two.admin"))
                .forEach(userRepository::delete);
    }

    private static void awaitBarrier(CyclicBarrier barrier) {
        try {
            barrier.await(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
