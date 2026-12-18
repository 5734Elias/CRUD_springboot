package com.example.authcrud.user;

import com.example.authcrud.common.PageResponse;
import com.example.authcrud.security.JwtActorDetails;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

/**
 * Endpoints de gerenciamento de perfil próprio (por publicId imutável) e administração de usuários.
 */
@RestController
@RequestMapping("/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping("/me")
    public UserResponse me(Authentication authentication) {
        return userService.getOwnProfile(UUID.fromString(authentication.getName()));
    }

    @PutMapping("/me")
    public UserResponse updateOwnProfile(
            Authentication authentication,
            @Valid @RequestBody UpdateProfileRequest req
    ) {
        return userService.updateOwnProfile(UUID.fromString(authentication.getName()), req);
    }

    @PatchMapping("/me/password")
    public ResponseEntity<Void> changeOwnPassword(
            Authentication authentication,
            @Valid @RequestBody ChangePasswordRequest req
    ) {
        userService.changeOwnPassword(UUID.fromString(authentication.getName()), req);
        return ResponseEntity.noContent().build();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping
    public PageResponse<UserResponse> listAll(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "id") String sortBy,
            @RequestParam(defaultValue = "asc") String direction,
            @RequestParam(required = false) String email,
            @RequestParam(required = false) Role role,
            @RequestParam(required = false) Boolean active
    ) {
        return userService.findAll(page, size, sortBy, direction, email, role, active);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/{id}")
    public UserResponse getById(@PathVariable Long id) {
        return userService.findById(id);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PutMapping("/{id}")
    public UserResponse update(
            Authentication authentication,
            @PathVariable Long id,
            @Valid @RequestBody UpdateUserRequest req
    ) {
        return userService.update(id, req, extractActor(authentication));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PatchMapping("/{id}/status")
    public UserResponse updateStatus(
            Authentication authentication,
            @PathVariable Long id,
            @Valid @RequestBody UpdateStatusRequest req
    ) {
        return userService.updateStatus(id, req.active(), extractActor(authentication));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PatchMapping("/{id}/role")
    public UserResponse updateRole(
            Authentication authentication,
            @PathVariable Long id,
            @Valid @RequestBody UpdateRoleRequest req
    ) {
        return userService.updateRole(id, req.role(), extractActor(authentication));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(Authentication authentication, @PathVariable Long id) {
        userService.delete(id, extractActor(authentication));
        return ResponseEntity.noContent().build();
    }

    private static JwtActorDetails extractActor(Authentication authentication) {
        if (authentication != null && authentication.getDetails() instanceof JwtActorDetails details) {
            return details;
        }
        return null;
    }
}
