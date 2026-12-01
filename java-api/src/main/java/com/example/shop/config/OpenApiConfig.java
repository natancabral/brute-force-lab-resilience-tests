package com.example.shop.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * springdoc-openapi generates the OpenAPI spec straight from the {@code @RestController}
 * classes (no hand-written YAML to keep in sync). This bean only adds metadata and the
 * "bearerAuth" security scheme so Swagger UI's "Authorize" button lets you paste the
 * {@code accessToken} from /api/v1/auth/login and call protected endpoints directly from the
 * browser.
 *
 * <p>UI: http://localhost:8881/swagger-ui.html &nbsp;&nbsp; Spec JSON: /v3/api-docs
 */
@Configuration
public class OpenApiConfig {

    private static final String BEARER_SCHEME = "bearerAuth";

    @Bean
    public OpenAPI shopOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("java-api — Shop (secure CRUD demo)")
                        .version("1.0.0")
                        .description("""
                                Same contract as the golang-api sibling project (see docs-and-reports/CONTRACT.md):
                                JWT (EdDSA) auth with rotating refresh tokens, progressive account
                                lockout, per-route rate limiting, RBAC + IDOR protection, product CRUD.

                                1. POST /api/v1/auth/register, then POST /api/v1/auth/login to get an
                                   accessToken.
                                2. Click "Authorize" below and paste the accessToken (no "Bearer "
                                   prefix needed, it's added automatically).
                                3. Call the /api/v1/products endpoints.
                                """)
                        .contact(new Contact().name("brute-force-lab-resilience-tests")))
                .components(new Components()
                        .addSecuritySchemes(BEARER_SCHEME, new SecurityScheme()
                                .name(BEARER_SCHEME)
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT")))
                .addSecurityItem(new SecurityRequirement().addList(BEARER_SCHEME));
    }
}
