package com.example.authcrud.security;

import com.example.authcrud.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:security_test_db;DB_CLOSE_DELAY=-1",
        "app.jwt.secret=k9X2mP7vQ4rT8wZ1bN6cF3hJ5sL0dG2yU4eA8iO1pM7qR9tV",
        "app.jwt.expiration-seconds=3600",
        "app.bootstrap.admin.enabled=true",
        "app.bootstrap.admin.name=Admin Bootstrap",
        "app.bootstrap.admin.email=admin.bootstrap@example.com",
        "app.bootstrap.admin.password=AdminStrong123!"
})
class UserManagementSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JwtService jwtService;

    private String loginAndGetToken(String email, String password) throws Exception {
        String body = objectMapper.writeValueAsString(Map.of("email", email, "password", password));
        MvcResult res = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("token").asText();
    }

    private AuthPair registerUser(String name, String email, String password) throws Exception {
        String body = objectMapper.writeValueAsString(Map.of(
                "name", name, "email", email, "password", password, "role", "ADMIN"
        ));
        MvcResult res = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.user.role").value("USER"))
                .andExpect(jsonPath("$.user.publicId").isNotEmpty())
                .andExpect(jsonPath("$.user.passwordHash").doesNotExist())
                .andReturn();
        JsonNode node = objectMapper.readTree(res.getResponse().getContentAsString());
        return new AuthPair(node.get("token").asText(), node.get("user").get("id").asLong());
    }

    private record AuthPair(String token, long id) {}

    @Test
    void shouldReturnUnauthorizedProblemDetailWhenUnauthenticated() throws Exception {
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.title").value("Unauthorized"));
    }

    @Test
    void shouldFailClosedWith503WhenDatabaseFailsInJwtFilter() throws Exception {
        UserRepository failingRepo = mock(UserRepository.class);
        when(failingRepo.findByPublicId(any(UUID.class)))
                .thenThrow(new DataAccessResourceFailureException("DB down"));

        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(jwtService, failingRepo, objectMapper);
        String validToken = jwtService.generateToken(UUID.randomUUID(), 1L, "USER", 0L);

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/users/me");
        req.addHeader("Authorization", "Bearer " + validToken);
        MockHttpServletResponse res = new MockHttpServletResponse();

        filter.doFilter(req, res, new MockFilterChain());
        assertEquals(503, res.getStatus());
    }

    @Test
    void shouldBlockH2ConsoleAndRestrictActuatorEndpoints() throws Exception {
        mockMvc.perform(get("/h2-console")).andExpect(status().isUnauthorized());

        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").doesNotExist());

        mockMvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/beans")).andExpect(status().isUnauthorized());
    }

    @Test
    void shouldValidateInputsBcryptLimitAndDuplicates() throws Exception {
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{invalid-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400));

        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\",\"email\":\"bad\",\"password\":\"123\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.name").exists())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());

        // > 72 bytes UTF-8 com emoji multibyte (4 bytes por emoji -> 20 emojis = 80 bytes)
        String multibytePassword = "😀".repeat(20);
        String over72Payload = objectMapper.writeValueAsString(Map.of(
                "name", "Teste Bytes", "email", "bytes@example.com", "password", multibytePassword
        ));
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(over72Payload))
                .andExpect(status().isBadRequest());

        registerUser("Duplicado Um", "dup.test@example.com", "Password123!");
        String dupPayload = "{\"name\":\"Outro\",\"email\":\"DUP.TEST@example.com\",\"password\":\"Password123!\"}";
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(dupPayload))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409));
    }

    @Test
    void shouldSupportOwnProfileUpdateAndInvalidateOldJwtOnPasswordChange() throws Exception {
        AuthPair pair = registerUser("Perfil Teste", "perfil.me@example.com", "Password123!");

        mockMvc.perform(put("/users/me")
                        .header("Authorization", "Bearer " + pair.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Perfil Atualizado\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Perfil Atualizado"))
                .andExpect(jsonPath("$.role").value("USER"));

        mockMvc.perform(patch("/users/me/password")
                        .header("Authorization", "Bearer " + pair.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"WrongPass1!\",\"newPassword\":\"NewPass123!\"}"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(patch("/users/me/password")
                        .header("Authorization", "Bearer " + pair.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"Password123!\",\"newPassword\":\"NewPass123!\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + pair.token()))
                .andExpect(status().isUnauthorized());

        String newToken = loginAndGetToken("perfil.me@example.com", "NewPass123!");
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + newToken))
                .andExpect(status().isOk());
    }

    @Test
    void shouldPreventOldTokenReuseAfterAccountDeletionOrEmailChange() throws Exception {
        String adminToken = loginAndGetToken("admin.bootstrap@example.com", "AdminStrong123!");
        AuthPair original = registerUser("Conta Original", "reuso.email@example.com", "Password123!");

        // Admin altera e-mail -> token antigo deve ser invalidado imediatamente
        mockMvc.perform(put("/users/" + original.id())
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Conta Renomeada\",\"email\":\"novo.email@example.com\",\"role\":\"USER\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("novo.email@example.com"));

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + original.token()))
                .andExpect(status().isUnauthorized());

        // Excluir conta e recriar nova conta com o mesmo e-mail: token antigo não pode autenticar a nova conta
        String updatedToken = loginAndGetToken("novo.email@example.com", "Password123!");
        mockMvc.perform(delete("/users/" + original.id())
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + updatedToken))
                .andExpect(status().isUnauthorized());

        registerUser("Nova Conta", "novo.email@example.com", "Password123!");
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + updatedToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldEnforceRbacPreventIdorAndProtectLastActiveAdmin() throws Exception {
        AuthPair normalUser = registerUser("Usuario Comum", "comum.rbac@example.com", "Password123!");
        String adminToken = loginAndGetToken("admin.bootstrap@example.com", "AdminStrong123!");

        mockMvc.perform(get("/users").header("Authorization", "Bearer " + normalUser.token()))
                .andExpect(status().isForbidden());

        // USER tentando consultar, alterar ou excluir outro usuário (IDOR/BOLA) -> 403
        mockMvc.perform(get("/users/1").header("Authorization", "Bearer " + normalUser.token()))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/users/1").header("Authorization", "Bearer " + normalUser.token()))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/users/" + normalUser.id() + "/role")
                        .header("Authorization", "Bearer " + normalUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"ADMIN\"}"))
                .andExpect(status().isForbidden());

        // Paginação, filtros e validação de limites/ordenação para ADMIN
        mockMvc.perform(get("/users?page=0&size=5&sortBy=email&direction=asc&role=USER")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", not(empty())))
                .andExpect(jsonPath("$.content[0].passwordHash").doesNotExist())
                .andExpect(jsonPath("$.content[0].tokenVersion").doesNotExist())
                .andExpect(jsonPath("$.content[0].rowVersion").doesNotExist());

        mockMvc.perform(get("/users?size=101").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/users?page=-1").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/users?sortBy=passwordHash").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());

        MvcResult meRes = mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        long adminId = objectMapper.readTree(meRes.getResponse().getContentAsString()).get("id").asLong();

        mockMvc.perform(patch("/users/" + adminId + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isConflict());

        // Desativar usuário comum bloqueia login (403) e reativar mantém token antigo inválido
        mockMvc.perform(patch("/users/" + normalUser.id() + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":false}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"comum.rbac@example.com\",\"password\":\"Password123!\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/users/" + normalUser.id() + "/status")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"active\":true}"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + normalUser.token()))
                .andExpect(status().isUnauthorized());
    }
}
