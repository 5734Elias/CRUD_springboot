package com.example.authcrud.config;

import com.example.authcrud.common.EmailNormalizer;
import com.example.authcrud.user.Role;
import com.example.authcrud.user.User;
import com.example.authcrud.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Bootstrap administrativo explícito, idempotente e controlado por variáveis de ambiente.
 * Desabilitado por padrão (app.bootstrap.admin.enabled=false). Nunca registra senhas em log.
 */
@Component
@ConditionalOnProperty(name = "app.bootstrap.admin.enabled", havingValue = "true")
public class AdminBootstrapRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapRunner.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String adminName;
    private final String adminEmail;
    private final String adminPassword;

    public AdminBootstrapRunner(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${app.bootstrap.admin.name:}") String adminName,
            @Value("${app.bootstrap.admin.email:}") String adminEmail,
            @Value("${app.bootstrap.admin.password:}") String adminPassword
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.adminName = adminName;
        this.adminEmail = adminEmail;
        this.adminPassword = adminPassword;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (adminName.isBlank() || adminEmail.isBlank() || adminPassword.isBlank()) {
            throw new IllegalStateException("Bootstrap admin habilitado, mas nome, e-mail ou senha não foram informados.");
        }
        if (adminPassword.length() < 8) {
            throw new IllegalStateException("Senha de bootstrap administrativo deve possuir pelo menos 8 caracteres.");
        }

        String normalizedEmail = EmailNormalizer.normalize(adminEmail);
        if (userRepository.existsByEmail(normalizedEmail)) {
            log.info("Bootstrap administrativo: conta já existente, nenhuma alteração aplicada.");
            return;
        }

        User admin = new User(
                adminName.trim(),
                normalizedEmail,
                passwordEncoder.encode(adminPassword),
                Role.ADMIN
        );
        userRepository.save(admin);
        log.info("Bootstrap administrativo: administrador inicial criado com sucesso.");
    }
}
