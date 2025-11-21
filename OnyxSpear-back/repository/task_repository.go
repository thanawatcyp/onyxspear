package repository

import (
	"errors"

	"github.com/yourusername/onyxspear/models"
	"gorm.io/gorm"
)

type TaskRepository struct {
	db *gorm.DB
}

func NewTaskRepository(db *gorm.DB) *TaskRepository {
	return &TaskRepository{db: db}
}

// CreateTask creates a new task in the database
func (r *TaskRepository) CreateTask(task *models.Task) error {
	if task == nil {
		return errors.New("task cannot be nil")
	}

	result := r.db.Create(task)
	if result.Error != nil {
		return result.Error
	}

	return nil
}

// GetTaskByID retrieves a task by its ID
func (r *TaskRepository) GetTaskByID(id uint) (*models.Task, error) {
	var task models.Task
	result := r.db.Preload("Results").First(&task, id)

	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, errors.New("task not found")
		}
		return nil, result.Error
	}

	return &task, nil
}

// GetAllTasks retrieves all tasks with pagination
func (r *TaskRepository) GetAllTasks(offset, limit int) ([]models.Task, error) {
	var tasks []models.Task
	result := r.db.Offset(offset).Limit(limit).Order("created_at DESC").Find(&tasks)

	if result.Error != nil {
		return nil, result.Error
	}

	return tasks, nil
}

// UpdateTaskStatus updates the status of a task
func (r *TaskRepository) UpdateTaskStatus(id uint, status models.TaskStatus) error {
	result := r.db.Model(&models.Task{}).Where("id = ?", id).Update("status", status)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return errors.New("task not found")
	}

	return nil
}

// UpdateTaskProgress updates the progress of a task
func (r *TaskRepository) UpdateTaskProgress(id uint, progress float64) error {
	result := r.db.Model(&models.Task{}).Where("id = ?", id).Update("progress", progress)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return errors.New("task not found")
	}

	return nil
}

// UpdateTaskError updates the error field of a task
func (r *TaskRepository) UpdateTaskError(id uint, errorMsg string) error {
	result := r.db.Model(&models.Task{}).Where("id = ?", id).Updates(map[string]interface{}{
		"error":  errorMsg,
		"status": models.TaskStatusFailed,
	})

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return errors.New("task not found")
	}

	return nil
}

// DeleteTask soft deletes a task
func (r *TaskRepository) DeleteTask(id uint) error {
	result := r.db.Delete(&models.Task{}, id)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return errors.New("task not found")
	}

	return nil
}

// CreateTaskResult creates a new task result
func (r *TaskRepository) CreateTaskResult(result *models.TaskResult) error {
	if result == nil {
		return errors.New("task result cannot be nil")
	}

	dbResult := r.db.Create(result)
	if dbResult.Error != nil {
		return dbResult.Error
	}

	return nil
}

// GetTasksByStatus retrieves tasks by status
func (r *TaskRepository) GetTasksByStatus(status models.TaskStatus) ([]models.Task, error) {
	var tasks []models.Task
	result := r.db.Where("status = ?", status).Order("created_at DESC").Find(&tasks)

	if result.Error != nil {
		return nil, result.Error
	}

	return tasks, nil
}
