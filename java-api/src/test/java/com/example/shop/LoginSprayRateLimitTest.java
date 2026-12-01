package com.example.shop;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A password spray tries one password per email, so the per IP+email bucket never fills; the
 * per-IP login ceiling must still throttle it (docs-and-reports/CONTRACT.md).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "app.data-dir=./data-test-spray",
        "app.rate-limit.login-ip-per-min=3",
        "app.rate-limit.ban-violation-threshold=1000"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class LoginSprayRateLimitTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void loginSprayAcrossEmails_hitsPerIpLimit() throws Exception {
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"spray" + i + "@example.com\",\"password\":\"WrongPassword1\"}"))
                    .andExpect(status().isUnauthorized());
        }
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"spray-last@example.com\",\"password\":\"WrongPassword1\"}"))
                .andExpect(status().isTooManyRequests());
    }
}
