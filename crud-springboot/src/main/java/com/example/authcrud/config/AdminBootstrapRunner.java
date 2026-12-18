package com.example.authcrud.config;

import com.example.authcrud.common.EmailNormalizer;
import com.example.authcrud.common.PasswordPolicy;
import com.example.authcrud.user.Role;
import com.example.authcrud.user.User;
import com.example.authcrud.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Bootstrap administrativo explícito, serializado, idempotente e controlado por variáveis de ambiente.
 * - Desabilitado por padrão (app.bootstrap.admin.enabled=false)
 * - Nunca promove USER existente nem redefine senhas silenciosamente
 * - Trata inicializações simultâneas com rollback limpo e revalidação em transação independente
 */
@Component
@ConditionalOnProperty(name = "app.bootstrap.admin.enabled", havingValue = "true")
public class AdminBootstrapRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapRunner.class);
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final Object BOOTSTRAP_LOCK = new Object();

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate txRequiresNew;
    private final String adminName;
    private final String adminEmail;
    private final String adminPassword;

    public AdminBootstrapRunner(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            PlatformTransactionManager transactionManager,
            @Value("${app.bootstrap.admin.name:}") String adminName,
            @Value("${app.bootstrap.admin.email:}") String adminEmail,
            @Value("${app.bootstrap.admin.password:}") String adminPassword
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.txRequiresNew = new TransactionTemplate(transactionManager);
        this.txRequiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.adminName = adminName;
        this.adminEmail = adminEmail;
        this.adminPassword = adminPassword;
    }

    @Override
    public void run(ApplicationArguments args) {
        String normalizedName = PasswordPolicy.normalizeName(adminName);
        String normalizedEmail = EmailNormalizer.normalize(adminEmail);

        if (normalizedName == null || normalizedName.length() < 2 || normalizedName.length() > 120) {
            throw new IllegalStateException("Nome do administrador bootstrap inválido (2 a 120 caracteres).");
        }
        if (normalizedEmail == null || normalizedEmail.length() > 160 || !EMAIL_PATTERN.matcher(normalizedEmail).matches()) {
            throw new IllegalStateException("E-mail do administrador bootstrap inválido.");
        }
        if (adminPassword == null || adminPassword.length() < 8) {
            throw new IllegalStateException("Senha de bootstrap administrativo deve possuir pelo menos 8 caracteres.");
        }
        try {
            PasswordPolicy.validateUtf8Length(adminPassword);
        } catch (RuntimeException ex) {
            throw new IllegalStateException(ex.getMessage(), ex);
        }

        synchronized (BOOTSTRAP_LOCK) {
            try {
                txRequiresNew.executeWithoutResult(status -> executeBootstrapInTx(normalizedName, normalizedEmail));
            } catch (DataIntegrityViolationException ex) {
                // Transação anterior sofreu rollback limpo; revalida em uma nova transação independente
                txRequiresNew.executeWithoutResult(status -> verifyExistingAfterRace(normalizedEmail));
            }
        }
    }

    private void executeBootstrapInTx(String normalizedName, String normalizedEmail) {
        Optional<User> existingByEmail = userRepository.findByEmail(normalizedEmail);
        if (existingByEmail.isPresent()) {
            validateAdminState(existingByEmail.get());
            log.info("Bootstrap administrativo: administrador configurado já existe e está ativo.");
            return;
        }

        List<User> existingAdmins = userRepository.findAllByRoleForUpdate(Role.ADMIN);
        if (!existingAdmins.isEmpty()) {
            boolean hasActiveAdmin = existingAdmins.stream().anyMatch(User::isActive);
            if (!hasActiveAdmin) {
                throw new IllegalStateException("Bootstrap administrativo abortado: existe administrador inativo no banco.");
            }
            log.info("Bootstrap administrativo: já existe administrador ativo; criação adicional ignorada.");
            return;
        }

        User admin = new User(
                normalizedName,
                normalizedEmail,
                passwordEncoder.encode(adminPassword),
                Role.ADMIN
        );
        userRepository.save(admin);
        log.info("Bootstrap administrativo: administrador inicial criado com sucesso.");
    }

    private void verifyExistingAfterRace(String normalizedEmail) {
        Optional<User> byEmail = userRepository.findByEmail(normalizedEmail);
        if (byEmail.isPresent()) {
            validateAdminState(byEmail.get());
            return;
        }
        long activeAdmins = userRepository.countByRoleAndActiveTrue(Role.ADMIN);
        if (activeAdmins == 0) {
            throw new IllegalStateException("Falha de concorrência no bootstrap: nenhum administrador ativo encontrado.");
        }
    }

    private static void validateAdminState(User user) {
        if (user.getRole() != Role.ADMIN) {
            throw new IllegalStateException("Bootstrap administrativo recusado: o e-mail informado pertence a um USER comum.");
        }
        if (!user.isActive()) {
            throw new IllegalStateException("Bootstrap administrativo recusado: o administrador informado está desativado.");
        }
    }
}
