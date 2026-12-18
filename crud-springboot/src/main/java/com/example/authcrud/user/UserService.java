package com.example.authcrud.user;

import com.example.authcrud.common.EmailNormalizer;
import com.example.authcrud.common.PageResponse;
import com.example.authcrud.common.PasswordPolicy;
import com.example.authcrud.exception.BadRequestException;
import com.example.authcrud.exception.ConflictException;
import com.example.authcrud.exception.ForbiddenException;
import com.example.authcrud.exception.NotFoundException;
import com.example.authcrud.exception.UnauthorizedException;
import com.example.authcrud.security.JwtActorDetails;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Serviço transacional de usuários com identidade imutável (publicId),
 * locks determinísticos para proteção do último ADMIN ativo e invalidação de JWT via tokenVersion.
 */
@Service
public class UserService {

    private static final int MAX_PAGE_SIZE = 100;
    private static final Set<String> ALLOWED_SORT_FIELDS = Set.of("id", "name", "email", "createdAt", "updatedAt");

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository repository, PasswordEncoder passwordEncoder) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
    }

    public UserResponse toResponse(User u) {
        return new UserResponse(
                u.getId(),
                u.getPublicId(),
                u.getName(),
                u.getEmail(),
                u.getRole(),
                u.isActive(),
                u.getCreatedAt(),
                u.getUpdatedAt()
        );
    }

    @Transactional(readOnly = true)
    public PageResponse<UserResponse> findAll(
            int page,
            int size,
            String sortBy,
            String direction,
            String emailFilter,
            Role roleFilter,
            Boolean activeFilter
    ) {
        if (page < 0) {
            throw new BadRequestException("Parâmetro 'page' não pode ser negativo");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new BadRequestException("Parâmetro 'size' deve estar entre 1 e " + MAX_PAGE_SIZE);
        }
        String safeSort = (sortBy == null || sortBy.isBlank()) ? "id" : sortBy.trim();
        if (!ALLOWED_SORT_FIELDS.contains(safeSort)) {
            throw new BadRequestException("Campo de ordenação não permitido: " + safeSort);
        }
        Sort.Direction sortDir = "desc".equalsIgnoreCase(direction) ? Sort.Direction.DESC : Sort.Direction.ASC;
        Pageable pageable = PageRequest.of(page, size, Sort.by(sortDir, safeSort));

        Specification<User> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (emailFilter != null && !emailFilter.isBlank()) {
                String normalized = EmailNormalizer.normalize(emailFilter);
                predicates.add(cb.like(cb.lower(root.get("email")), "%" + normalized + "%"));
            }
            if (roleFilter != null) {
                predicates.add(cb.equal(root.get("role"), roleFilter));
            }
            if (activeFilter != null) {
                predicates.add(cb.equal(root.get("active"), activeFilter));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<UserResponse> result = repository.findAll(spec, pageable).map(this::toResponse);
        return new PageResponse<>(
                result.getContent(),
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages(),
                result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public UserResponse findById(Long id) {
        User u = repository.findById(id).orElseThrow(() -> new NotFoundException("Usuário não encontrado"));
        return toResponse(u);
    }

    @Transactional(readOnly = true)
    public UserResponse getOwnProfile(UUID publicId) {
        User u = repository.findByPublicId(publicId)
                .orElseThrow(() -> new UnauthorizedException("Usuário não autenticado"));
        return toResponse(u);
    }

    @Transactional
    public UserResponse updateOwnProfile(UUID publicId, UpdateProfileRequest req) {
        String normalizedName = PasswordPolicy.normalizeName(req.name());
        if (normalizedName == null || normalizedName.length() < 2) {
            throw new BadRequestException("Nome deve ter pelo menos 2 caracteres");
        }
        User u = repository.findByPublicIdForUpdate(publicId)
                .orElseThrow(() -> new UnauthorizedException("Usuário não autenticado"));
        u.setName(normalizedName);
        return toResponse(repository.save(u));
    }

    @Transactional
    public void changeOwnPassword(UUID publicId, ChangePasswordRequest req) {
        PasswordPolicy.validateUtf8Length(req.currentPassword());
        PasswordPolicy.validateUtf8Length(req.newPassword());

        User u = repository.findByPublicIdForUpdate(publicId)
                .orElseThrow(() -> new UnauthorizedException("Usuário não autenticado"));

        if (!passwordEncoder.matches(req.currentPassword(), u.getPasswordHash())) {
            throw new UnauthorizedException("Senha atual incorreta");
        }
        if (passwordEncoder.matches(req.newPassword(), u.getPasswordHash())) {
            throw new BadRequestException("A nova senha deve ser diferente da senha atual");
        }

        u.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        u.incrementTokenVersion();
        repository.save(u);
    }

    @Transactional
    public UserResponse update(Long id, UpdateUserRequest req) {
        return update(id, req, null);
    }

    @Transactional
    public UserResponse update(Long id, UpdateUserRequest req, JwtActorDetails actor) {
        // Ordem determinística de lock: bloqueia admins ativos primeiro para evitar deadlocks
        List<User> activeAdmins = repository.findActiveByRoleForUpdate(Role.ADMIN);
        verifyActiveAdminActor(activeAdmins, actor);
        User u = repository.findByIdForUpdate(id)
                .orElseThrow(() -> new NotFoundException("Usuário não encontrado"));

        String normalizedEmail = EmailNormalizer.normalize(req.email());
        String normalizedName = PasswordPolicy.normalizeName(req.name());
        if (normalizedName == null || normalizedName.length() < 2) {
            throw new BadRequestException("Nome deve ter pelo menos 2 caracteres");
        }

        boolean emailChanged = !u.getEmail().equals(normalizedEmail);
        if (emailChanged && repository.existsByEmail(normalizedEmail)) {
            throw new ConflictException("Já existe um usuário com este e-mail");
        }

        boolean roleChanged = u.getRole() != req.role();
        if (u.getRole() == Role.ADMIN && u.isActive() && req.role() != Role.ADMIN) {
            if (activeAdmins.size() <= 1) {
                throw new ConflictException("Não é permitido rebaixar o último administrador ativo");
            }
        }

        u.setName(normalizedName);
        u.setEmail(normalizedEmail);
        u.setRole(req.role());
        if (roleChanged || emailChanged) {
            u.incrementTokenVersion();
        }

        return toResponse(repository.save(u));
    }

    @Transactional
    public UserResponse updateStatus(Long id, boolean active) {
        return updateStatus(id, active, null);
    }

    @Transactional
    public UserResponse updateStatus(Long id, boolean active, JwtActorDetails actor) {
        List<User> activeAdmins = repository.findActiveByRoleForUpdate(Role.ADMIN);
        verifyActiveAdminActor(activeAdmins, actor);
        User u = repository.findByIdForUpdate(id)
                .orElseThrow(() -> new NotFoundException("Usuário não encontrado"));

        if (u.getRole() == Role.ADMIN && u.isActive() && !active) {
            if (activeAdmins.size() <= 1) {
                throw new ConflictException("Não é permitido desativar o último administrador ativo");
            }
        }

        if (u.isActive() != active) {
            u.setActive(active);
            u.incrementTokenVersion();
            u = repository.save(u);
        }
        return toResponse(u);
    }

    @Transactional
    public UserResponse updateRole(Long id, Role newRole) {
        return updateRole(id, newRole, null);
    }

    @Transactional
    public UserResponse updateRole(Long id, Role newRole, JwtActorDetails actor) {
        List<User> activeAdmins = repository.findActiveByRoleForUpdate(Role.ADMIN);
        verifyActiveAdminActor(activeAdmins, actor);
        User u = repository.findByIdForUpdate(id)
                .orElseThrow(() -> new NotFoundException("Usuário não encontrado"));

        if (u.getRole() == Role.ADMIN && u.isActive() && newRole != Role.ADMIN) {
            if (activeAdmins.size() <= 1) {
                throw new ConflictException("Não é permitido rebaixar o último administrador ativo");
            }
        }

        if (u.getRole() != newRole) {
            u.setRole(newRole);
            u.incrementTokenVersion();
            u = repository.save(u);
        }
        return toResponse(u);
    }

    @Transactional
    public void delete(Long id) {
        delete(id, null);
    }

    @Transactional
    public void delete(Long id, JwtActorDetails actor) {
        List<User> activeAdmins = repository.findActiveByRoleForUpdate(Role.ADMIN);
        verifyActiveAdminActor(activeAdmins, actor);
        User u = repository.findByIdForUpdate(id)
                .orElseThrow(() -> new NotFoundException("Usuário não encontrado"));

        if (u.getRole() == Role.ADMIN && u.isActive()) {
            if (activeAdmins.size() <= 1) {
                throw new ConflictException("Não é permitido excluir o último administrador ativo");
            }
        }
        repository.delete(u);
    }

    private static void verifyActiveAdminActor(List<User> activeAdmins, JwtActorDetails actor) {
        if (actor == null) {
            return;
        }
        User actorUser = activeAdmins.stream()
                .filter(a -> a.getPublicId().equals(actor.publicId()))
                .findFirst()
                .orElseThrow(() -> new ForbiddenException("Privilégios administrativos revogados ou conta inativa"));
        if (actorUser.getTokenVersion() != actor.tokenVersion()) {
            throw new UnauthorizedException("Sessão administrativa expirada ou invalidada");
        }
    }
}
