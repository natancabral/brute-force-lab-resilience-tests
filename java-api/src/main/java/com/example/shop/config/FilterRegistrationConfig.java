package com.example.shop.config;

import com.example.shop.adapter.in.web.JwtAuthFilter;
import com.example.shop.adapter.in.web.RateLimitFilter;
import jakarta.servlet.Filter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * {@link JwtAuthFilter} and {@link RateLimitFilter} are Spring-managed {@code @Component}s (so
 * {@link SecurityConfig} can inject and wire them explicitly, in order, into the Spring Security
 * filter chain) but must NOT also be auto-registered as generic servlet filters by Spring Boot -
 * that would run them twice per request. These registrations disable the generic auto-registration.
 */
@Configuration
public class FilterRegistrationConfig {

    @Bean
    public FilterRegistrationBean<Filter> jwtAuthFilterRegistration(JwtAuthFilter filter) {
        FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    public FilterRegistrationBean<Filter> rateLimitFilterRegistration(RateLimitFilter filter) {
        FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
