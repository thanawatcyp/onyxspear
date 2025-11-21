package config

import (
	"fmt"
	"os"
	"strconv"
)

type Config struct {
	ServerPort     string
	DatabaseURL    string
	RedisURL       string
	DeepSeekAPIKey string
	DeepSeekAPIURL string
}

func LoadConfig() *Config {
	// Build DATABASE_URL from separate variables if DATABASE_URL is not set
	databaseURL := getEnv("DATABASE_URL", "")
	if databaseURL == "" {
		dbHost := getEnv("DB_HOST", "localhost")
		dbPort := getEnv("DB_PORT", "3306")
		dbUser := getEnv("DB_USER", "root")
		dbPassword := getEnv("DB_PASSWORD", "password")
		dbName := getEnv("DB_NAME", "onyxspear")

		databaseURL = fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=True&loc=Local",
			dbUser, dbPassword, dbHost, dbPort, dbName)
	}

	return &Config{
		ServerPort:     getEnv("SERVER_PORT", "3000"),
		DatabaseURL:    databaseURL,
		RedisURL:       getEnv("REDIS_URL", "localhost:6379"),
		DeepSeekAPIKey: getEnv("DEEPSEEK_API_KEY", ""),
		DeepSeekAPIURL: getEnv("DEEPSEEK_API_URL", "https://api.deepseek.com/v1"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	valueStr := getEnv(key, "")
	if value, err := strconv.Atoi(valueStr); err == nil {
		return value
	}
	return defaultValue
}
