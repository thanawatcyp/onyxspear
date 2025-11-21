package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
)

// QueueType represents the type of queue (fast or comprehensive)
type QueueType string

const (
	// Queue types
	QueueTypeFast          QueueType = "fast"
	QueueTypeComprehensive QueueType = "comprehensive"

	// Redis keys for FAST queue
	FastQueueKey      = "redteam:tasks:fast_queue"
	FastProcessingKey = "redteam:tasks:fast_processing"

	// Redis keys for COMPREHENSIVE queue
	ComprehensiveQueueKey      = "redteam:tasks:comprehensive_queue"
	ComprehensiveProcessingKey = "redteam:tasks:comprehensive_processing"

	// Legacy keys (backward compatibility - we'll remove these later)
	TaskQueueKey = "redteam:tasks:queue"
	TaskListKey  = "redteam:tasks:processing"
)

type JobQueue struct {
	client *redis.Client
	ctx    context.Context
}

type Job struct {
	TaskID    uint      `json:"task_id"`
	Target    string    `json:"target"`
	Modules   []string  `json:"modules"`
	CreatedAt time.Time `json:"created_at"`
}

func NewJobQueue(redisURL string) (*JobQueue, error) {
	client := redis.NewClient(&redis.Options{
		Addr:         redisURL,
		Password:     "", // no password set
		DB:           0,  // use default DB
		DialTimeout:  10 * time.Second,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		PoolSize:     10,
		PoolTimeout:  30 * time.Second,
	})

	ctx := context.Background()

	// Test connection
	_, err := client.Ping(ctx).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	log.Println("Successfully connected to Redis")

	return &JobQueue{
		client: client,
		ctx:    ctx,
	}, nil
}

// PushJob adds a new job to the specified queue (fast or comprehensive)
// Parameters:
//   - job: The job to add
//   - queueType: Either QueueTypeFast or QueueTypeComprehensive
func (q *JobQueue) PushJob(job *Job, queueType QueueType) error {
	if job == nil {
		return fmt.Errorf("job cannot be nil")
	}

	job.CreatedAt = time.Now()

	jobData, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("failed to marshal job: %w", err)
	}

	// Choose the correct queue based on type
	var queueKey string
	switch queueType {
	case QueueTypeFast:
		queueKey = FastQueueKey
	case QueueTypeComprehensive:
		queueKey = ComprehensiveQueueKey
	default:
		return fmt.Errorf("invalid queue type: %s", queueType)
	}

	// Push to the selected queue
	err = q.client.LPush(q.ctx, queueKey, jobData).Err()
	if err != nil {
		return fmt.Errorf("failed to push job to queue: %w", err)
	}

	log.Printf("[%s Queue] Job pushed: TaskID=%d, Target=%s", queueType, job.TaskID, job.Target)
	return nil
}

// PopJob retrieves and removes a job from the specified queue (blocking)
// Parameters:
//   - timeout: How long to wait if queue is empty
//   - queueType: Either QueueTypeFast or QueueTypeComprehensive
func (q *JobQueue) PopJob(timeout time.Duration, queueType QueueType) (*Job, error) {
	// Choose the correct queue and processing list based on type
	var queueKey, processingKey string
	switch queueType {
	case QueueTypeFast:
		queueKey = FastQueueKey
		processingKey = FastProcessingKey
	case QueueTypeComprehensive:
		queueKey = ComprehensiveQueueKey
		processingKey = ComprehensiveProcessingKey
	default:
		return nil, fmt.Errorf("invalid queue type: %s", queueType)
	}

	// BRPop blocks until a job is available (or timeout)
	result, err := q.client.BRPop(q.ctx, timeout, queueKey).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil // No job available (timeout reached)
		}
		return nil, fmt.Errorf("failed to pop job from queue: %w", err)
	}

	if len(result) < 2 {
		return nil, fmt.Errorf("invalid result from queue")
	}

	var job Job
	err = json.Unmarshal([]byte(result[1]), &job)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal job: %w", err)
	}

	// Add to processing list (track which jobs are currently running)
	err = q.client.LPush(q.ctx, processingKey, result[1]).Err()
	if err != nil {
		log.Printf("[%s Queue] Warning: failed to add job to processing list: %v", queueType, err)
	}

	log.Printf("[%s Queue] Job popped: TaskID=%d, Target=%s", queueType, job.TaskID, job.Target)
	return &job, nil
}

// GetQueueLength returns the number of jobs in the specified queue
func (q *JobQueue) GetQueueLength(queueType QueueType) (int64, error) {
	var queueKey string
	switch queueType {
	case QueueTypeFast:
		queueKey = FastQueueKey
	case QueueTypeComprehensive:
		queueKey = ComprehensiveQueueKey
	default:
		return 0, fmt.Errorf("invalid queue type: %s", queueType)
	}

	length, err := q.client.LLen(q.ctx, queueKey).Result()
	if err != nil {
		return 0, fmt.Errorf("failed to get queue length: %w", err)
	}
	return length, nil
}

// GetFastQueueLength returns the number of jobs in the fast queue
func (q *JobQueue) GetFastQueueLength() (int64, error) {
	return q.GetQueueLength(QueueTypeFast)
}

// GetComprehensiveQueueLength returns the number of jobs in the comprehensive queue
func (q *JobQueue) GetComprehensiveQueueLength() (int64, error) {
	return q.GetQueueLength(QueueTypeComprehensive)
}

// GetTotalQueueLength returns the total number of jobs in both queues
func (q *JobQueue) GetTotalQueueLength() (int64, error) {
	fastLen, err := q.GetFastQueueLength()
	if err != nil {
		return 0, err
	}

	comprehensiveLen, err := q.GetComprehensiveQueueLength()
	if err != nil {
		return 0, err
	}

	return fastLen + comprehensiveLen, nil
}

// RemoveFromProcessing removes a job from the processing list
// It checks BOTH fast and comprehensive processing lists
func (q *JobQueue) RemoveFromProcessing(taskID uint) error {
	// Try to remove from both processing lists
	// We don't know which queue the job came from, so check both
	processingKeys := []string{FastProcessingKey, ComprehensiveProcessingKey}

	for _, processingKey := range processingKeys {
		// Get all items from this processing list
		items, err := q.client.LRange(q.ctx, processingKey, 0, -1).Result()
		if err != nil {
			log.Printf("Warning: failed to get processing list %s: %v", processingKey, err)
			continue
		}

		// Find and remove the matching job
		for _, item := range items {
			var job Job
			if err := json.Unmarshal([]byte(item), &job); err != nil {
				continue
			}

			if job.TaskID == taskID {
				err := q.client.LRem(q.ctx, processingKey, 1, item).Err()
				if err != nil {
					return fmt.Errorf("failed to remove job from processing list: %w", err)
				}
				log.Printf("Job removed from processing list: TaskID=%d", taskID)
				return nil
			}
		}
	}

	return nil
}

// ClearQueue clears all jobs from BOTH queues
func (q *JobQueue) ClearQueue() error {
	// Clear both fast and comprehensive queues
	err := q.client.Del(q.ctx, FastQueueKey, ComprehensiveQueueKey).Err()
	if err != nil {
		return fmt.Errorf("failed to clear queues: %w", err)
	}
	log.Println("All queues cleared (fast + comprehensive)")
	return nil
}

// ClearFastQueue clears only the fast queue
func (q *JobQueue) ClearFastQueue() error {
	err := q.client.Del(q.ctx, FastQueueKey).Err()
	if err != nil {
		return fmt.Errorf("failed to clear fast queue: %w", err)
	}
	log.Println("Fast queue cleared")
	return nil
}

// ClearComprehensiveQueue clears only the comprehensive queue
func (q *JobQueue) ClearComprehensiveQueue() error {
	err := q.client.Del(q.ctx, ComprehensiveQueueKey).Err()
	if err != nil {
		return fmt.Errorf("failed to clear comprehensive queue: %w", err)
	}
	log.Println("Comprehensive queue cleared")
	return nil
}

// Close closes the Redis connection
func (q *JobQueue) Close() error {
	return q.client.Close()
}
