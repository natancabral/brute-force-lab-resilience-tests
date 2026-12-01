// Package config loads 12-factor configuration from environment variables,
// using the exact names defined in docs-and-reports/CONTRACT.md so java-api and
// golang-api stay interchangeable in deployment tooling.
package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Port         string
	AdminEmail   string
	AdminPassword string

	JWTIssuer   string
	JWTAudience string

	AccessTokenTTLMin   int
	RefreshTokenTTLDays int

	RateLimitLoginPerMin  int
	// RateLimitLoginIPPerMin caps logins per IP across all emails, so a
	// password spray (one attempt per email) can't get a fresh bucket for
	// every address it tries.
	RateLimitLoginIPPerMin int
	RateLimitGlobalPerSec int

	CORSAllowedOrigins []string

	LogLevel string

	// SwaggerEnabled toggles /swagger-ui/ and /v3/api-docs. The UI loads
	// swagger-ui-dist from the jsdelivr CDN under a relaxed CSP, so turn it
	// off (SWAGGER_ENABLED=false) outside development.
	SwaggerEnabled bool

	DataDir string
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func Load() *Config {
	origins := getEnv("CORS_ALLOWED_ORIGINS", "")
	var originList []string
	if origins != "" {
		for _, o := range strings.Split(origins, ",") {
			o = strings.TrimSpace(o)
			if o != "" {
				originList = append(originList, o)
			}
		}
	}

	return &Config{
		Port:          getEnv("PORT", "8882"),
		AdminEmail:    getEnv("ADMIN_EMAIL", ""),
		AdminPassword: getEnv("ADMIN_PASSWORD", ""),

		JWTIssuer:   getEnv("JWT_ISSUER", "golang-api"),
		JWTAudience: getEnv("JWT_AUDIENCE", "shop-api"),

		AccessTokenTTLMin:   getEnvInt("ACCESS_TOKEN_TTL_MIN", 10),
		RefreshTokenTTLDays: getEnvInt("REFRESH_TOKEN_TTL_DAYS", 7),

		RateLimitLoginPerMin:  getEnvInt("RATE_LIMIT_LOGIN_PER_MIN", 5),
		RateLimitLoginIPPerMin: getEnvInt("RATE_LIMIT_LOGIN_IP_PER_MIN", 20),
		RateLimitGlobalPerSec: getEnvInt("RATE_LIMIT_GLOBAL_PER_SEC", 100),

		CORSAllowedOrigins: originList,

		LogLevel: getEnv("LOG_LEVEL", "info"),

		SwaggerEnabled: getEnv("SWAGGER_ENABLED", "true") != "false",

		DataDir: getEnv("DATA_DIR", "data"),
	}
}
