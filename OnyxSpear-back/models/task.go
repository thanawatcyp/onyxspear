package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"time"

	"gorm.io/gorm"
)

type TaskStatus string

const (
	TaskStatusPending    TaskStatus = "pending"
	TaskStatusRunning    TaskStatus = "running"
	TaskStatusCompleted  TaskStatus = "completed"
	TaskStatusFailed     TaskStatus = "failed"
	TaskStatusCancelled  TaskStatus = "cancelled"
)

type Task struct {
	ID          uint           `gorm:"primarykey" json:"id"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`

	Target      string         `gorm:"type:varchar(500);not null" json:"target"`
	TargetType  string         `gorm:"type:varchar(50);not null" json:"target_type"` // url, ip, domain
	Modules     StringArray    `gorm:"type:json" json:"modules"`
	Status      TaskStatus     `gorm:"type:varchar(50);default:'pending'" json:"status"`
	Progress    float64        `gorm:"default:0" json:"progress"`
	Results     []TaskResult   `gorm:"foreignKey:TaskID" json:"results,omitempty"`
	Error       string         `gorm:"type:text" json:"error,omitempty"`
	Metadata    JSONB          `gorm:"type:json" json:"metadata,omitempty"`
}

type TaskResult struct {
	ID          uint           `gorm:"primarykey" json:"id"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`

	TaskID      uint           `gorm:"not null;index" json:"task_id"`
	Module      string         `gorm:"type:varchar(100);not null" json:"module"`
	Severity    string         `gorm:"type:varchar(50)" json:"severity"` // critical, high, medium, low, info
	Title       string         `gorm:"type:varchar(500)" json:"title"`
	Description string         `gorm:"type:text" json:"description"`
	Evidence    JSONB          `gorm:"type:json" json:"evidence,omitempty"`
	Remediation string         `gorm:"type:text" json:"remediation,omitempty"`
}

// StringArray custom type for MySQL JSON array of strings
type StringArray []string

func (s StringArray) Value() (driver.Value, error) {
	if len(s) == 0 {
		return json.Marshal([]string{})
	}
	return json.Marshal(s)
}

func (s *StringArray) Scan(value interface{}) error {
	if value == nil {
		*s = []string{}
		return nil
	}

	bytes, ok := value.([]byte)
	if !ok {
		return errors.New("failed to unmarshal StringArray value")
	}

	return json.Unmarshal(bytes, s)
}

// JSONB custom type for MySQL JSON
type JSONB map[string]interface{}

func (j JSONB) Value() (driver.Value, error) {
	if len(j) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(j)
}

func (j *JSONB) Scan(value interface{}) error {
	if value == nil {
		*j = make(map[string]interface{})
		return nil
	}

	bytes, ok := value.([]byte)
	if !ok {
		return errors.New("failed to unmarshal JSONB value")
	}

	return json.Unmarshal(bytes, j)
}
