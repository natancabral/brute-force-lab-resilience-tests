package com.example.shop;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ShopApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeAll
    static void cleanDataDir() throws IOException {
        Path dir = Path.of("./data-test");
        if (Files.exists(dir)) {
            Files.walkFileTree(dir, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    Files.delete(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path d, IOException exc) throws IOException {
                    Files.delete(d);
                    return FileVisitResult.CONTINUE;
                }
            });
        }
    }

    private String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    private String register(String email, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isCreated());
        return email;
    }

    private JsonNode loginRaw(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }

    private String login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode node = objectMapper.readTree(result.getResponse().getContentAsString());
        return node.get("accessToken").asText();
    }

    @Test
    void health_isPublic() throws Exception {
        mockMvc.perform(get("/health")).andExpect(status().isOk());
        mockMvc.perform(get("/ready")).andExpect(status().isOk());
    }

    @Test
    void register_thenLogin_succeeds() throws Exception {
        String email = uniqueEmail();
        register(email, "StrongPass123");

        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"StrongPass123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists())
                .andReturn();

        JsonNode node = objectMapper.readTree(result.getResponse().getContentAsString());
        org.junit.jupiter.api.Assertions.assertTrue(node.get("expiresIn").asLong() > 0);
    }

    @Test
    void register_duplicateEmail_returns409() throws Exception {
        String email = uniqueEmail();
        register(email, "StrongPass123");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"AnotherPass123\"}"))
                .andExpect(status().isConflict())
                .andExpect(content().contentType("application/problem+json"));
    }

    @Test
    void login_wrongPassword_returns401() throws Exception {
        String email = uniqueEmail();
        register(email, "StrongPass123");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"WrongPassword1\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void login_nonExistentUser_returns401SameAsWrongPassword() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"nobody-" + UUID.randomUUID() + "@example.com\",\"password\":\"WhateverPass1\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void lockout_after5failures_returns423WithRetryAfter() throws Exception {
        String email = uniqueEmail();
        register(email, "StrongPass123");

        for (int i = 0; i < 4; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"" + email + "\",\"password\":\"WrongPassword1\"}"))
                    .andExpect(status().isUnauthorized());
        }

        // 5th failure should trigger the lock (threshold=5 in application.yml default)
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"WrongPassword1\"}"))
                .andExpect(status().isLocked())
                .andExpect(header().exists("Retry-After"));

        // Even correct password should be rejected (423) while locked.
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"StrongPass123\"}"))
                .andExpect(status().isLocked());
    }

    @Test
    void refresh_rotatesToken_andDetectsReuse() throws Exception {
        String email = uniqueEmail();
        register(email, "StrongPass123");
        JsonNode loginResult = loginRaw(email, "StrongPass123");
        String firstRefreshToken = loginResult.get("refreshToken").asText();

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + firstRefreshToken + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode rotated = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String secondRefreshToken = rotated.get("refreshToken").asText();
        org.junit.jupiter.api.Assertions.assertNotEquals(firstRefreshToken, secondRefreshToken);

        // Using the new token again should still work (not yet rotated again).
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + secondRefreshToken + "\"}"))
                .andExpect(status().isOk());

        // Reusing the FIRST (already-rotated) token must be rejected and revoke the whole family:
        // a subsequent use of the (valid) third-generation token must also fail now.
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + firstRefreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logout_revokesRefreshToken() throws Exception {
        String email = register(uniqueEmail(), "Password123!");
        JsonNode pair = loginRaw(email, "Password123!");
        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("Authorization", "Bearer " + pair.get("accessToken").asText()))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + pair.get("refreshToken").asText() + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void concurrentRefresh_onlyOneWins() throws Exception {
        String email = register(uniqueEmail(), "Password123!");
        String refresh = loginRaw(email, "Password123!").get("refreshToken").asText();
        String body = "{\"refreshToken\":\"" + refresh + "\"}";

        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            java.util.List<java.util.concurrent.Future<Integer>> results = new java.util.ArrayList<>();
            for (int i = 0; i < 8; i++) {
                results.add(pool.submit(() -> mockMvc.perform(post("/api/v1/auth/refresh")
                                .contentType(MediaType.APPLICATION_JSON).content(body))
                        .andReturn().getResponse().getStatus()));
            }
            int ok = 0;
            for (var f : results) {
                if (f.get() == 200) ok++;
            }
            org.junit.jupiter.api.Assertions.assertEquals(1, ok);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void duplicateRegister_doesNotConfirmEmail() throws Exception {
        String email = register(uniqueEmail(), "Password123!");
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"Password123!\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("registration could not be completed"));
    }

    @Test
    void passwordPolicy_isLengthOnly() throws Exception {
        register(uniqueEmail(), "correct horse battery");
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + uniqueEmail() + "\",\"password\":\"Sh0rt!pass1\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void productCrud_rbac_and_idorProtection() throws Exception {
        String ownerEmail = uniqueEmail();
        String otherEmail = uniqueEmail();
        register(ownerEmail, "StrongPass123");
        register(otherEmail, "StrongPass123");

        String ownerToken = login(ownerEmail, "StrongPass123");
        String otherToken = login(otherEmail, "StrongPass123");
        String adminToken = login("admin@test.local", "AdminPass123!");

        String sku = "SKU-" + UUID.randomUUID();
        MvcResult createResult = mockMvc.perform(post("/api/v1/products")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sku\":\"" + sku + "\",\"name\":\"Widget\",\"description\":\"d\"," +
                                "\"priceCents\":1000,\"stock\":5,\"active\":true}"))
                .andExpect(status().isCreated())
                .andReturn();
        JsonNode created = objectMapper.readTree(createResult.getResponse().getContentAsString());
        String productId = created.get("id").asText();

        // List & get are allowed for any authenticated user.
        mockMvc.perform(get("/api/v1/products").header("Authorization", "Bearer " + otherToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray());
        mockMvc.perform(get("/api/v1/products/" + productId).header("Authorization", "Bearer " + otherToken))
                .andExpect(status().isOk());

        // IDOR: a non-owner, non-admin user cannot update someone else's product.
        mockMvc.perform(put("/api/v1/products/" + productId)
                        .header("Authorization", "Bearer " + otherToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sku\":\"" + sku + "\",\"name\":\"Hacked\",\"description\":\"d\"," +
                                "\"priceCents\":1,\"stock\":0,\"active\":true,\"version\":0}"))
                .andExpect(status().isForbidden());

        // Owner can update their own product.
        mockMvc.perform(patch("/api/v1/products/" + productId)
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"stock\":10,\"version\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stock").value(10));

        // Non-admin cannot delete (RBAC).
        mockMvc.perform(delete("/api/v1/products/" + productId).header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isForbidden());

        // No token at all -> 401.
        mockMvc.perform(get("/api/v1/products/" + productId)).andExpect(status().isUnauthorized());

        // ADMIN can delete.
        mockMvc.perform(delete("/api/v1/products/" + productId).header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/products/" + productId).header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isNotFound());
    }
}
