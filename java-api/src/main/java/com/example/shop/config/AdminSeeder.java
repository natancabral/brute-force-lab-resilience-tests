package com.example.shop.config;

import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.PasswordHasher;
import com.example.shop.application.port.out.UserRepository;
import com.example.shop.domain.Role;
import com.example.shop.domain.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.UUID;

/** Seeds an initial ADMIN user from ADMIN_EMAIL/ADMIN_PASSWORD env vars, if both are set and no
 * such user exists yet. Never hardcodes a password; does nothing if the env vars are absent. */
@Component
@Order(1)
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRepository userRepository;
    private final PasswordHasher passwordHasher;
    private final ClockPort clock;
    private final AppProperties props;

    public AdminSeeder(UserRepository userRepository, PasswordHasher passwordHasher, ClockPort clock,
                        AppProperties props) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
        this.clock = clock;
        this.props = props;
    }

    @Override
    public void run(ApplicationArguments args) {
        String email = props.getAdmin().getEmail();
        String password = props.getAdmin().getPassword();
        if (email == null || email.isBlank() || password == null || password.isBlank()) {
            return;
        }
        String emailNorm = email.toLowerCase();
        if (userRepository.existsByEmailNorm(emailNorm)) {
            log.info("Admin user {} already exists; skipping seed", email);
            return;
        }
        User admin = User.newUser(UUID.randomUUID().toString(), email, passwordHasher.hash(password), Role.ADMIN,
                clock.now());
        userRepository.insert(admin);
        log.info("Seeded ADMIN user {}", email);
    }
}
