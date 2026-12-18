package com.example.authcrud.user;

import com.example.authcrud.common.EmailNormalizer;
import com.example.authcrud.common.PasswordPolicy;
import jakarta.persistence.*;

import java.time.Instant;
import java.util.UUID;

/**
 * Entidade JPA de usuário.
 * - publicId (UUID) é a identidade imutável usada no subject do JWT.
 * - rowVersion (@Version) controla concorrência otimista, independente de tokenVersion.
 * - tokenVersion invalida sessões JWT após troca de senha, e-mail, papel ou status.
 */
@Entity
@Table(name = "tb_users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, updatable = false, length = 36)
    private UUID publicId;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(nullable = false, unique = true, length = 160)
    private String email;

    @Column(nullable = false, length = 120)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role = Role.USER;

    @Column(nullable = false)
    private boolean active = true;

    @Column(nullable = false)
    private long tokenVersion = 0L;

    @Version
    @Column(nullable = false)
    private Long rowVersion = 0L;

    @Column(nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(nullable = false)
    private Instant updatedAt = Instant.now();

    public User() {}

    public User(String name, String email, String passwordHash, Role role) {
        this.publicId = UUID.randomUUID();
        this.name = PasswordPolicy.normalizeName(name);
        this.email = EmailNormalizer.normalize(email);
        this.passwordHash = passwordHash;
        this.role = role == null ? Role.USER : role;
        this.active = true;
        this.tokenVersion = 0L;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (this.publicId == null) {
            this.publicId = UUID.randomUUID();
        }
        this.createdAt = now;
        this.updatedAt = now;
        this.name = PasswordPolicy.normalizeName(this.name);
        this.email = EmailNormalizer.normalize(this.email);
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
        this.name = PasswordPolicy.normalizeName(this.name);
        this.email = EmailNormalizer.normalize(this.email);
    }

    public Long getId() { return id; }
    public UUID getPublicId() { return publicId; }
    public String getName() { return name; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public Role getRole() { return role; }
    public boolean isActive() { return active; }
    public long getTokenVersion() { return tokenVersion; }
    public Long getRowVersion() { return rowVersion; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }

    public void setName(String name) { this.name = PasswordPolicy.normalizeName(name); }
    public void setEmail(String email) { this.email = EmailNormalizer.normalize(email); }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }
    public void setRole(Role role) { this.role = role; }
    public void setActive(boolean active) { this.active = active; }
    public void incrementTokenVersion() { this.tokenVersion += 1L; }
}
