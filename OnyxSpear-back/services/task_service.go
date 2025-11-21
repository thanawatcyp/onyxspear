package services

import (
	"fmt"
	"log"

	"github.com/yourusername/onyxspear/models"
	"github.com/yourusername/onyxspear/queue"
	"github.com/yourusername/onyxspear/repository"
	"github.com/yourusername/onyxspear/utils"
)

type TaskService struct {
	taskRepo *repository.TaskRepository
	jobQueue *queue.JobQueue
}

func NewTaskService(taskRepo *repository.TaskRepository, jobQueue *queue.JobQueue) *TaskService {
	return &TaskService{
		taskRepo: taskRepo,
		jobQueue: jobQueue,
	}
}

type CreateTaskRequest struct {
	Target   string   `json:"target"`
	Modules  []string `json:"modules"`
	ScanMode string   `json:"scan_mode"` // "simple" or "comprehensive" (default: "simple")
}

type CreateTaskResponse struct {
	Success bool         `json:"success"`
	Message string       `json:"message,omitempty"`
	Task    *models.Task `json:"task,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// CreateTask validates target, saves task to DB, and pushes to queue
func (s *TaskService) CreateTask(req *CreateTaskRequest) (*CreateTaskResponse, error) {
	// Step 1: Validate target URL/IP
	validatedTarget, err := utils.ValidateTarget(req.Target)
	if err != nil {
		log.Printf("Target validation failed: %v", err)
		return &CreateTaskResponse{
			Success: false,
			Error:   fmt.Sprintf("Invalid target: %v", err),
		}, nil
	}

	// Step 2: Validate modules
	err = utils.ValidateModules(req.Modules)
	if err != nil {
		log.Printf("Module validation failed: %v", err)
		return &CreateTaskResponse{
			Success: false,
			Error:   fmt.Sprintf("Invalid modules: %v", err),
		}, nil
	}

	// Step 3: Determine scan mode (default to "simple" if not specified)
	scanMode := req.ScanMode
	if scanMode == "" {
		scanMode = "simple" // Default to fast/simple scans
	}
	if scanMode != "simple" && scanMode != "comprehensive" {
		log.Printf("Invalid scan mode: %s, defaulting to 'simple'", scanMode)
		scanMode = "simple"
	}

	// Step 4: Create task object
	task := &models.Task{
		Target:     validatedTarget.Target,
		TargetType: string(validatedTarget.TargetType),
		Modules:    models.StringArray(req.Modules),
		Status:     models.TaskStatusPending,
		Progress:   0,
		Metadata: models.JSONB{
			"host":      validatedTarget.Host,
			"port":      validatedTarget.Port,
			"scan_mode": scanMode, // Store scan mode in metadata
		},
	}

	// Step 4: Save task into DB
	err = s.taskRepo.CreateTask(task)
	if err != nil {
		log.Printf("Failed to create task in database: %v", err)
		return nil, fmt.Errorf("failed to create task: %w", err)
	}

	log.Printf("Task created successfully: ID=%d, Target=%s, Type=%s",
		task.ID, task.Target, task.TargetType)

	// Step 5: Push job to the APPROPRIATE queue based on scan mode
	if s.jobQueue != nil {
		job := &queue.Job{
			TaskID:  task.ID,
			Target:  task.Target,
			Modules: []string(task.Modules),
		}

		// Determine which queue to use based on scan mode
		var queueType queue.QueueType
		if scanMode == "comprehensive" {
			queueType = queue.QueueTypeComprehensive
			log.Printf("Task %d → COMPREHENSIVE queue (long scan)", task.ID)
		} else {
			queueType = queue.QueueTypeFast
			log.Printf("Task %d → FAST queue (quick scan)", task.ID)
		}

		// Push to the selected queue
		err = s.jobQueue.PushJob(job, queueType)
		if err != nil {
			log.Printf("Failed to push job to %s queue: %v", queueType, err)
			// Update task status to failed
			s.taskRepo.UpdateTaskError(task.ID, "Failed to queue task: "+err.Error())
			return nil, fmt.Errorf("failed to queue task: %w", err)
		}

		log.Printf("✅ Job pushed to %s queue successfully: TaskID=%d", queueType, task.ID)
	} else {
		log.Printf("WARNING: Redis queue not available - task %d created but not queued", task.ID)
	}

	return &CreateTaskResponse{
		Success: true,
		Message: "Task created and queued successfully",
		Task:    task,
	}, nil
}

// GetTask retrieves a task by ID
func (s *TaskService) GetTask(id uint) (*models.Task, error) {
	return s.taskRepo.GetTaskByID(id)
}

// GetAllTasks retrieves all tasks with pagination
func (s *TaskService) GetAllTasks(page, pageSize int) ([]models.Task, error) {
	offset := (page - 1) * pageSize
	return s.taskRepo.GetAllTasks(offset, pageSize)
}

// GetQueueStatus returns the current queue status for BOTH queues
func (s *TaskService) GetQueueStatus() (map[string]interface{}, error) {
	if s.jobQueue == nil {
		return map[string]interface{}{
			"queue_length":              0,
			"fast_queue_length":         0,
			"comprehensive_queue_length": 0,
			"status":                    "unavailable",
			"message":                   "Redis queue is not available",
		}, nil
	}

	// Get fast queue length
	fastLen, err := s.jobQueue.GetFastQueueLength()
	if err != nil {
		return nil, err
	}

	// Get comprehensive queue length
	comprehensiveLen, err := s.jobQueue.GetComprehensiveQueueLength()
	if err != nil {
		return nil, err
	}

	// Get total
	totalLen := fastLen + comprehensiveLen

	return map[string]interface{}{
		"status":                     "available",
		"queue_length":               totalLen, // Total across both queues
		"fast_queue_length":          fastLen,
		"comprehensive_queue_length": comprehensiveLen,
		"queues": map[string]interface{}{
			"fast": map[string]interface{}{
				"length":      fastLen,
				"description": "Quick scans (10-30 seconds)",
			},
			"comprehensive": map[string]interface{}{
				"length":      comprehensiveLen,
				"description": "Thorough scans (2-5 minutes)",
			},
		},
	}, nil
}
