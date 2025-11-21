package routes

import (
	"github.com/gofiber/fiber/v2"
	"github.com/yourusername/onyxspear/handlers"
)

func SetupRoutes(app *fiber.App, taskHandler *handlers.TaskHandler) {
	api := app.Group("/api")

	// Task routes
	tasks := api.Group("/tasks")
	tasks.Post("/", taskHandler.CreateTask)
	tasks.Get("/", taskHandler.GetAllTasks)
	tasks.Get("/:id", taskHandler.GetTask)

	// Queue routes
	queue := api.Group("/queue")
	queue.Get("/status", taskHandler.GetQueueStatus)

	// Health check
	api.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status": "ok",
			"service": "OnyxSpear Red-Team Agent System",
		})
	})
}
