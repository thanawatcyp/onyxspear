package database

import (
	"fmt"
	"log"
	"time"

	"github.com/yourusername/onyxspear/models"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB

func Connect(databaseURL string) error {
	var err error

	DB, err = gorm.Open(mysql.Open(databaseURL), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Info),
	})

	if err != nil {
		return fmt.Errorf("failed to connect to database: %w", err)
	}

	// Get underlying SQL database to configure connection pool
	sqlDB, err := DB.DB()
	if err != nil {
		return fmt.Errorf("failed to get database instance: %w", err)
	}

	// Configure connection pool to handle concurrent workers + API requests
	// This is CRITICAL for preventing database bottlenecks!

	// SetMaxOpenConns: Maximum number of open connections to the database
	// We need enough for: FastWorker + ComprehensiveWorker + API requests
	// Recommended: 10-20 for small applications
	sqlDB.SetMaxOpenConns(20)

	// SetMaxIdleConns: Maximum number of connections in the idle pool
	// These connections are kept open and ready for reuse
	// Should be lower than MaxOpenConns
	sqlDB.SetMaxIdleConns(10)

	// SetConnMaxLifetime: Maximum amount of time a connection can be reused
	// Prevents stale connections and MySQL "gone away" errors
	// 5 minutes is a safe default
	sqlDB.SetConnMaxLifetime(5 * time.Minute)

	// SetConnMaxIdleTime: Maximum time a connection can be idle before closing
	// Helps clean up unused connections
	sqlDB.SetConnMaxIdleTime(2 * time.Minute)

	log.Println("✅ Database connection established with optimized pool settings:")
	log.Println("   - Max Open Connections: 20")
	log.Println("   - Max Idle Connections: 10")
	log.Println("   - Connection Max Lifetime: 5 minutes")
	log.Println("   - Connection Max Idle Time: 2 minutes")

	return nil
}

func Migrate() error {
	err := DB.AutoMigrate(
		&models.Task{},
		&models.TaskResult{},
	)

	if err != nil {
		return fmt.Errorf("failed to migrate database: %w", err)
	}

	log.Println("Database migration completed")
	return nil
}

func Close() error {
	sqlDB, err := DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}
