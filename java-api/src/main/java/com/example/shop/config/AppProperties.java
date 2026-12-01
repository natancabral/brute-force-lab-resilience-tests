package com.example.shop.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app")
public class AppProperties {

    private String dataDir = "./data";
    private Jwt jwt = new Jwt();
    private Admin admin = new Admin();
    private RateLimit rateLimit = new RateLimit();
    private Lockout lockout = new Lockout();
    private Cors cors = new Cors();

    public static class Jwt {
        private String issuer = "shop-java-api";
        private String audience = "shop-clients";
        private int accessTtlMinutes = 10;
        private int refreshTtlDays = 7;
        private int clockSkewSeconds = 30;

        public String getIssuer() { return issuer; }
        public void setIssuer(String issuer) { this.issuer = issuer; }
        public String getAudience() { return audience; }
        public void setAudience(String audience) { this.audience = audience; }
        public int getAccessTtlMinutes() { return accessTtlMinutes; }
        public void setAccessTtlMinutes(int accessTtlMinutes) { this.accessTtlMinutes = accessTtlMinutes; }
        public int getRefreshTtlDays() { return refreshTtlDays; }
        public void setRefreshTtlDays(int refreshTtlDays) { this.refreshTtlDays = refreshTtlDays; }
        public int getClockSkewSeconds() { return clockSkewSeconds; }
        public void setClockSkewSeconds(int clockSkewSeconds) { this.clockSkewSeconds = clockSkewSeconds; }
    }

    public static class Admin {
        private String email = "";
        private String password = "";

        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
    }

    public static class RateLimit {
        private int windowSeconds = 60;
        private int loginPerMin = 5;
        /** Logins per IP across all emails, so a spray (one attempt per email) is throttled too. */
        private int loginIpPerMin = 20;
        private int registerPerMin = 3;
        private int refreshPerMin = 10;
        private int productsReadPerMin = 100;
        private int productsWritePerMin = 30;
        private int globalPerSec = 100;
        private int banViolationThreshold = 10;
        private int banDurationSeconds = 600;

        public int getWindowSeconds() { return windowSeconds; }
        public void setWindowSeconds(int windowSeconds) { this.windowSeconds = windowSeconds; }
        public int getLoginPerMin() { return loginPerMin; }
        public void setLoginPerMin(int loginPerMin) { this.loginPerMin = loginPerMin; }
        public int getLoginIpPerMin() { return loginIpPerMin; }
        public void setLoginIpPerMin(int loginIpPerMin) { this.loginIpPerMin = loginIpPerMin; }
        public int getRegisterPerMin() { return registerPerMin; }
        public void setRegisterPerMin(int registerPerMin) { this.registerPerMin = registerPerMin; }
        public int getRefreshPerMin() { return refreshPerMin; }
        public void setRefreshPerMin(int refreshPerMin) { this.refreshPerMin = refreshPerMin; }
        public int getProductsReadPerMin() { return productsReadPerMin; }
        public void setProductsReadPerMin(int productsReadPerMin) { this.productsReadPerMin = productsReadPerMin; }
        public int getProductsWritePerMin() { return productsWritePerMin; }
        public void setProductsWritePerMin(int productsWritePerMin) { this.productsWritePerMin = productsWritePerMin; }
        public int getGlobalPerSec() { return globalPerSec; }
        public void setGlobalPerSec(int globalPerSec) { this.globalPerSec = globalPerSec; }
        public int getBanViolationThreshold() { return banViolationThreshold; }
        public void setBanViolationThreshold(int banViolationThreshold) { this.banViolationThreshold = banViolationThreshold; }
        public int getBanDurationSeconds() { return banDurationSeconds; }
        public void setBanDurationSeconds(int banDurationSeconds) { this.banDurationSeconds = banDurationSeconds; }
    }

    public static class Lockout {
        private int threshold = 5;
        private long initialSeconds = 900;
        private long maxSeconds = 7200;

        public int getThreshold() { return threshold; }
        public void setThreshold(int threshold) { this.threshold = threshold; }
        public long getInitialSeconds() { return initialSeconds; }
        public void setInitialSeconds(long initialSeconds) { this.initialSeconds = initialSeconds; }
        public long getMaxSeconds() { return maxSeconds; }
        public void setMaxSeconds(long maxSeconds) { this.maxSeconds = maxSeconds; }
    }

    public static class Cors {
        private String allowedOrigins = "";

        public String getAllowedOrigins() { return allowedOrigins; }
        public void setAllowedOrigins(String allowedOrigins) { this.allowedOrigins = allowedOrigins; }
    }

    public String getDataDir() { return dataDir; }
    public void setDataDir(String dataDir) { this.dataDir = dataDir; }
    public Jwt getJwt() { return jwt; }
    public void setJwt(Jwt jwt) { this.jwt = jwt; }
    public Admin getAdmin() { return admin; }
    public void setAdmin(Admin admin) { this.admin = admin; }
    public RateLimit getRateLimit() { return rateLimit; }
    public void setRateLimit(RateLimit rateLimit) { this.rateLimit = rateLimit; }
    public Lockout getLockout() { return lockout; }
    public void setLockout(Lockout lockout) { this.lockout = lockout; }
    public Cors getCors() { return cors; }
    public void setCors(Cors cors) { this.cors = cors; }
}
