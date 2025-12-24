package worker

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/yourusername/onyxspear/models"
	"github.com/yourusername/onyxspear/modules"
	"github.com/yourusername/onyxspear/queue"
	"github.com/yourusername/onyxspear/repository"
)

// FastWorker handles SIMPLE/FAST port scans
// This worker is designed for quick scans (10-30 seconds)
// It won't block the system because scans complete quickly
type FastWorker struct {
	taskRepo    *repository.TaskRepository
	jobQueue    *queue.JobQueue
	stopChan    chan bool
	browserPool *modules.BrowserPool // Browser pool for DOM XSS scanning
}

// NewFastWorker creates a new fast worker instance
// Parameters:
//   - taskRepo: Database repository to save/update tasks
//   - jobQueue: Redis queue to get jobs from
func NewFastWorker(taskRepo *repository.TaskRepository, jobQueue *queue.JobQueue) *FastWorker {
	// Initialize browser pool for DOM XSS scanning (max 5 browsers for fast worker)
	browserPool, err := modules.NewBrowserPool(5)
	if err != nil {
		log.Printf("[FastWorker] WARNING: Failed to create browser pool: %v. DOM XSS scanning may fail.", err)
		browserPool = nil
	} else {
		log.Println("[FastWorker] Browser pool initialized successfully (max 5 browsers)")
	}

	return &FastWorker{
		taskRepo:    taskRepo,
		jobQueue:    jobQueue,
		stopChan:    make(chan bool),
		browserPool: browserPool,
	}
}

// Start begins processing jobs from the fast queue
// This runs in a goroutine (background thread)
// It continuously checks the queue for new jobs
func (w *FastWorker) Start() {
	log.Println("[FastWorker] Starting background worker for FAST scans...")

	// Run in goroutine (background)
	go func() {
		// Infinite loop - keep checking for jobs
		for {
			select {
			case <-w.stopChan:
				// If stop signal received, exit gracefully
				log.Println("[FastWorker] Stopping fast worker...")
				return
			default:
				// Pop job from FAST queue (blocking call with 5 second timeout)
				// If no job available, it waits 5 seconds then returns nil
				// NOTE: We only process jobs from the FAST queue (not comprehensive queue)
				job, err := w.jobQueue.PopJob(5*time.Second, queue.QueueTypeFast)
				if err != nil {
					// Error getting job, wait a bit and try again
					time.Sleep(2 * time.Second)
					continue
				}

				if job == nil {
					// No job in queue, wait and check again
					time.Sleep(2 * time.Second)
					continue
				}

				// Got a job! Process it
				log.Printf("[FastWorker] ⚡ Processing FAST scan: TaskID=%d, Target=%s",
					job.TaskID, job.Target)

				// Process the job (this is where the actual scan happens)
				w.processJob(job)

				// Remove from processing list
				w.jobQueue.RemoveFromProcessing(job.TaskID)
			}
		}
	}()

	log.Println("[FastWorker] Fast worker started successfully")
}

// Stop stops the worker gracefully
func (w *FastWorker) Stop() {
	log.Println("[FastWorker] Sending stop signal to fast worker...")
	w.stopChan <- true

	// Close browser pool
	if w.browserPool != nil {
		log.Println("[FastWorker] Closing browser pool...")
		w.browserPool.Close()
	}
}

// processJob processes a single fast scan job
// This method:
// 1. Updates task status to "running"
// 2. Runs the SIMPLE port scan (not comprehensive)
// 3. Saves results to database
// 4. Updates task status to "completed"
func (w *FastWorker) processJob(job *queue.Job) {
	// Step 1: Update task status to "running"
	err := w.taskRepo.UpdateTaskStatus(job.TaskID, models.TaskStatusRunning)
	if err != nil {
		log.Printf("[FastWorker] Failed to update task status: %v", err)
		return
	}

	log.Printf("[FastWorker] Task %d status → 'running'", job.TaskID)

	// Step 2: Get task details from database
	task, err := w.taskRepo.GetTaskByID(job.TaskID)
	if err != nil {
		log.Printf("[FastWorker] Failed to get task %d: %v", job.TaskID, err)
		w.taskRepo.UpdateTaskError(job.TaskID, fmt.Sprintf("Failed to get task: %v", err))
		return
	}

	// Step 3: Extract target host from metadata
	// The metadata contains the actual host to scan
	host, ok := task.Metadata["host"].(string)
	if !ok || host == "" {
		host = task.Target
	}

	// Step 4: Process each module (usually just "port_scan")
	totalModules := len(job.Modules)
	for i, module := range job.Modules {
		log.Printf("[FastWorker] Running module '%s' for task %d (%d/%d)",
			module, job.TaskID, i+1, totalModules)

		// Update progress (0-100%)
		progress := (float64(i) / float64(totalModules)) * 100
		w.taskRepo.UpdateTaskProgress(job.TaskID, progress)

		// Determine target to use based on module type
		// Port scan needs just host, XSS/HTTP needs full URL
		var targetToUse string
		if module == "port_scan" {
			targetToUse = host // Use extracted host (IP/domain only)
		} else {
			targetToUse = task.Target // Use full URL for XSS, HTTP header scan, etc.
		}

		// Step 5: Execute the module (SIMPLE SCAN - not comprehensive)
		results, err := w.executeFastModule(module, targetToUse)
		if err != nil {
			log.Printf("[FastWorker] Module '%s' failed: %v", module, err)
			w.saveErrorResult(job.TaskID, module, err)
			continue
		}

		// Step 6: Save results to database
		for _, result := range results {
			result.TaskID = job.TaskID
			err = w.taskRepo.CreateTaskResult(result)
			if err != nil {
				log.Printf("[FastWorker] Failed to save result: %v", err)
			}
		}

		log.Printf("[FastWorker] ✅ Module '%s' completed: %d results found",
			module, len(results))
	}

	// Step 7: Mark task as completed
	w.taskRepo.UpdateTaskProgress(job.TaskID, 100.0)
	err = w.taskRepo.UpdateTaskStatus(job.TaskID, models.TaskStatusCompleted)
	if err != nil {
		log.Printf("[FastWorker] Failed to update task status: %v", err)
		return
	}

	log.Printf("[FastWorker] 🎉 Task %d completed successfully in FAST mode", job.TaskID)
}

// executeFastModule executes a security module in FAST mode
// For port_scan, this uses the SIMPLE scan (not comprehensive)
// Simple scan:
//   - Only runs ONE nmap command (TCP Connect scan)
//   - Takes 10-30 seconds
//   - Returns basic port information
func (w *FastWorker) executeFastModule(moduleName string, target string) ([]*models.TaskResult, error) {
	switch moduleName {
	case "port_scan":
		// Create scanner
		scanner := modules.NewPortScanner(target)

		// Run SIMPLE scan (not comprehensive)
		// This calls the regular Run() method which does:
		// - Single nmap -sT command (TCP Connect scan)
		// - Scans top 1000 ports
		// - Takes 10-30 seconds
		log.Printf("[FastWorker] Running SIMPLE port scan (fast mode)")
		return scanner.Run()

	case "http_header_scan":
		// Create HTTP header scanner
		scanner := modules.NewHTTPHeaderScanner(target)

		// Run HTTP header analysis
		// This makes a single HTTP request and analyzes headers
		// - Takes 1-5 seconds
		log.Printf("[FastWorker] Running HTTP header scan (fast mode)")
		return scanner.Run()

	case "xss":
		// Run BOTH XSS scanners in PARALLEL for complete coverage
		// - Reflected XSS (HTTP-based): 3-10 seconds
		// - DOM XSS (Browser-based): 10-20 seconds
		// Total time: ~15-20 seconds (parallel execution)
		log.Printf("[FastWorker] Running COMBINED XSS scan (Reflected + DOM XSS in parallel)")

		var wg sync.WaitGroup
		var reflectedResults []*models.TaskResult
		var domResults []*models.TaskResult
		var reflectedErr, domErr error

		// Scanner 1: Reflected XSS (runs in parallel)
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[FastWorker] [Parallel 1/2] Starting Reflected XSS scanner...")
			scanner := modules.NewXSSScanner(target)
			reflectedResults, reflectedErr = scanner.Run()
			log.Printf("[FastWorker] [Parallel 1/2] Reflected XSS completed: %d results", len(reflectedResults))
		}()

		// Scanner 2: DOM XSS (runs in parallel)
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[FastWorker] [Parallel 2/2] Starting DOM XSS scanner...")
			scanner := modules.NewDOMXSSScanner(target, w.browserPool)
			domResults, domErr = scanner.Run()
			log.Printf("[FastWorker] [Parallel 2/2] DOM XSS completed: %d results", len(domResults))
		}()

		// Wait for both scanners to complete
		wg.Wait()

		// Combine results from both scanners
		var combinedResults []*models.TaskResult
		if reflectedErr == nil {
			combinedResults = append(combinedResults, reflectedResults...)
		} else {
			log.Printf("[FastWorker] Reflected XSS scanner error: %v", reflectedErr)
		}

		if domErr == nil {
			combinedResults = append(combinedResults, domResults...)
		} else {
			log.Printf("[FastWorker] DOM XSS scanner error: %v", domErr)
		}

		log.Printf("[FastWorker] ✅ Combined XSS scan completed: %d total results", len(combinedResults))
		return combinedResults, nil

	case "sql_injection":
		// Run SQL Injection scanner in SIMPLE/FAST mode
		// - Tests GET parameters only
		// - Uses error-based detection only
		// - Takes 5-10 seconds
		log.Printf("[FastWorker] Running SQL injection scan (error-based only)")
		scanner := modules.NewSQLInjectionScanner(target)
		return scanner.Run()

	default:
		// Module not implemented
		return []*models.TaskResult{
			{
				Module:      moduleName,
				Title:       "Module Not Implemented",
				Description: fmt.Sprintf("Module '%s' is not yet implemented", moduleName),
				Severity:    "info",
				Evidence: models.JSONB{
					"module": moduleName,
					"target": target,
				},
				Remediation: "This module is planned but not yet available",
			},
		}, nil
	}
}

// saveErrorResult saves an error when a module fails
func (w *FastWorker) saveErrorResult(taskID uint, module string, err error) {
	errorResult := &models.TaskResult{
		TaskID:      taskID,
		Module:      module,
		Title:       fmt.Sprintf("Module Error: %s", module),
		Description: fmt.Sprintf("Failed to execute module: %v", err),
		Severity:    "critical",
		Evidence: models.JSONB{
			"error":  err.Error(),
			"module": module,
		},
		Remediation: "Check logs for more details about this error",
	}

	saveErr := w.taskRepo.CreateTaskResult(errorResult)
	if saveErr != nil {
		log.Printf("[FastWorker] Failed to save error result: %v", saveErr)
	}
}
