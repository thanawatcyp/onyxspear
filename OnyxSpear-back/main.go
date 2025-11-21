package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/joho/godotenv"
	"github.com/yourusername/onyxspear/config"
	"github.com/yourusername/onyxspear/database"
	"github.com/yourusername/onyxspear/handlers"
	"github.com/yourusername/onyxspear/queue"
	"github.com/yourusername/onyxspear/repository"
	"github.com/yourusername/onyxspear/routes"
	"github.com/yourusername/onyxspear/services"
	"github.com/yourusername/onyxspear/worker"
)

func main() {
	// Load .env file
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using environment variables or defaults")
	}

	// Load configuration
	cfg := config.LoadConfig()

	// Initialize Fiber app
	app := fiber.New(fiber.Config{
		AppName: "OnyxSpear Red-Team Agent System",
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if e, ok := err.(*fiber.Error); ok {
				code = e.Code
			}
			return c.Status(code).JSON(fiber.Map{
				"success": false,
				"error":   err.Error(),
			})
		},
	})

	// Middleware
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${time}] ${status} - ${method} ${path} (${latency})\n",
	}))
	app.Use(cors.New(cors.Config{
		AllowOrigins: "*",
		AllowMethods: "GET,POST,PUT,DELETE,OPTIONS",
		AllowHeaders: "Origin, Content-Type, Accept, Authorization",
	}))

	// Connect to database
	if err := database.Connect(cfg.DatabaseURL); err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	// Run migrations
	if err := database.Migrate(); err != nil {
		log.Fatalf("Failed to migrate database: %v", err)
	}

	// Initialize job queue (optional - will warn if Redis is unavailable)
	jobQueue, err := queue.NewJobQueue(cfg.RedisURL)
	if err != nil {
		log.Printf("WARNING: Failed to initialize job queue (Redis): %v", err)
		log.Println("WARNING: The application will run but task queueing will not work.")
		log.Println("WARNING: Please install and start Redis to enable full functionality.")
		jobQueue = nil
	} else {
		defer jobQueue.Close()
	}

	// Initialize repositories
	taskRepo := repository.NewTaskRepository(database.DB)

	// Initialize services
	taskService := services.NewTaskService(taskRepo, jobQueue)

	// Initialize handlers
	taskHandler := handlers.NewTaskHandler(taskService)

	// Setup routes
	routes.SetupRoutes(app, taskHandler)

	// Start BOTH background workers if Redis is available
	var fastWorker *worker.FastWorker
	var comprehensiveWorker *worker.ComprehensiveWorker
	if jobQueue != nil {
		// Start Fast Worker (for quick scans)
		fastWorker = worker.NewFastWorker(taskRepo, jobQueue)
		fastWorker.Start()
		log.Println("✅ FastWorker started successfully (handles quick scans)")

		// Start Comprehensive Worker (for thorough scans)
		comprehensiveWorker = worker.NewComprehensiveWorker(taskRepo, jobQueue)
		comprehensiveWorker.Start()
		log.Println("✅ ComprehensiveWorker started successfully (handles thorough scans)")

		log.Println("🚀 Dual-queue system active: Fast and Comprehensive workers running independently!")
	} else {
		log.Println("WARNING: Background workers not started (Redis unavailable)")
	}

	// Graceful shutdown
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-c
		log.Println("Gracefully shutting down...")
		if fastWorker != nil {
			fastWorker.Stop()
			log.Println("FastWorker stopped")
		}
		if comprehensiveWorker != nil {
			comprehensiveWorker.Stop()
			log.Println("ComprehensiveWorker stopped")
		}
		app.Shutdown()
	}()

	// Start server
	log.Printf("Starting server on port %s...", cfg.ServerPort)
	if err := app.Listen(":" + cfg.ServerPort); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}

	// Cleanup
	log.Println("Running cleanup tasks...")
	database.Close()
}
