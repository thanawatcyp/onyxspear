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

// ComprehensiveWorker handles COMPREHENSIVE/DEEP port scans
// This worker is designed for thorough scans (2-5 minutes)
// It runs separately from FastWorker so it doesn't block fast scans
type ComprehensiveWorker struct {
	taskRepo    *repository.TaskRepository
	jobQueue    *queue.JobQueue
	stopChan    chan bool
	browserPool *modules.BrowserPool // Browser pool for Stored XSS scanning
}

// NewComprehensiveWorker creates a new comprehensive worker instance
func NewComprehensiveWorker(taskRepo *repository.TaskRepository, jobQueue *queue.JobQueue) *ComprehensiveWorker {
	// Initialize browser pool for Stored XSS scanning (max 3 browsers for comprehensive worker)
	browserPool, err := modules.NewBrowserPool(3)
	if err != nil {
		log.Printf("[ComprehensiveWorker] WARNING: Failed to create browser pool: %v. Stored XSS scanning may fail.", err)
		browserPool = nil
	} else {
		log.Println("[ComprehensiveWorker] Browser pool initialized successfully (max 3 browsers)")
	}

	return &ComprehensiveWorker{
		taskRepo:    taskRepo,
		jobQueue:    jobQueue,
		stopChan:    make(chan bool),
		browserPool: browserPool,
	}
}

// Start begins processing comprehensive scan jobs
// This runs in its own goroutine, separate from the fast worker
func (w *ComprehensiveWorker) Start() {
	log.Println("[ComprehensiveWorker] Starting background worker for COMPREHENSIVE scans...")

	go func() {
		for {
			select {
			case <-w.stopChan:
				log.Println("[ComprehensiveWorker] Stopping comprehensive worker...")
				return
			default:
				// Pop job from COMPREHENSIVE queue (blocking call with 5 second timeout)
				// NOTE: We only process jobs from the COMPREHENSIVE queue (not fast queue)
				job, err := w.jobQueue.PopJob(5*time.Second, queue.QueueTypeComprehensive)
				if err != nil {
					time.Sleep(2 * time.Second)
					continue
				}

				if job == nil {
					time.Sleep(2 * time.Second)
					continue
				}

				// Process comprehensive scan (this will take 2-5 minutes)
				log.Printf("[ComprehensiveWorker] 🔬 Processing COMPREHENSIVE scan: TaskID=%d, Target=%s",
					job.TaskID, job.Target)

				w.processJob(job)

				w.jobQueue.RemoveFromProcessing(job.TaskID)
			}
		}
	}()

	log.Println("[ComprehensiveWorker] Comprehensive worker started successfully")
}

// Stop stops the worker gracefully
func (w *ComprehensiveWorker) Stop() {
	log.Println("[ComprehensiveWorker] Sending stop signal to comprehensive worker...")
	w.stopChan <- true

	// Close browser pool
	if w.browserPool != nil {
		log.Println("[ComprehensiveWorker] Closing browser pool...")
		w.browserPool.Close()
	}
}

// processJob processes a comprehensive scan job
// This runs ALL 6 scan types and takes 2-5 minutes
func (w *ComprehensiveWorker) processJob(job *queue.Job) {
	// Update status to running
	err := w.taskRepo.UpdateTaskStatus(job.TaskID, models.TaskStatusRunning)
	if err != nil {
		log.Printf("[ComprehensiveWorker] Failed to update task status: %v", err)
		return
	}

	log.Printf("[ComprehensiveWorker] Task %d status → 'running' (COMPREHENSIVE MODE)", job.TaskID)

	// Get task details
	task, err := w.taskRepo.GetTaskByID(job.TaskID)
	if err != nil {
		log.Printf("[ComprehensiveWorker] Failed to get task %d: %v", job.TaskID, err)
		w.taskRepo.UpdateTaskError(job.TaskID, fmt.Sprintf("Failed to get task: %v", err))
		return
	}

	// Extract target host for port scanning
	host, ok := task.Metadata["host"].(string)
	if !ok || host == "" {
		host = task.Target
	}

	// Process each module
	totalModules := len(job.Modules)
	for i, module := range job.Modules {
		log.Printf("[ComprehensiveWorker] Running module '%s' for task %d (%d/%d)",
			module, job.TaskID, i+1, totalModules)

		// Update progress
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

		// Execute comprehensive module (this is SLOW but THOROUGH)
		results, err := w.executeComprehensiveModule(module, targetToUse, job.TaskID)
		if err != nil {
			log.Printf("[ComprehensiveWorker] Module '%s' failed: %v", module, err)
			w.saveErrorResult(job.TaskID, module, err)
			continue
		}

		log.Printf("[ComprehensiveWorker] ✅ Module '%s' completed: %d results found",
			module, len(results))

		// Save results to database
		w.saveResultsImmediately(job.TaskID, results)
	}

	// Mark as completed
	w.taskRepo.UpdateTaskProgress(job.TaskID, 100.0)
	err = w.taskRepo.UpdateTaskStatus(job.TaskID, models.TaskStatusCompleted)
	if err != nil {
		log.Printf("[ComprehensiveWorker] Failed to update task status: %v", err)
		return
	}

	log.Printf("[ComprehensiveWorker] 🎉 Task %d completed successfully in COMPREHENSIVE mode", job.TaskID)
}

// executeComprehensiveModule executes a module in COMPREHENSIVE mode
// This runs ALL 6 scan types and saves results progressively
func (w *ComprehensiveWorker) executeComprehensiveModule(moduleName string, target string, taskID uint) ([]*models.TaskResult, error) {
	switch moduleName {
	case "port_scan":
		// Run comprehensive scan with PROGRESSIVE SAVING
		log.Printf("[ComprehensiveWorker] Running COMPREHENSIVE port scan (6 scan types)")
		return w.runProgressiveComprehensiveScan(target, taskID)

	case "http_header_scan":
		// HTTP header scanning is already complete and fast (1-5 seconds)
		// No need for separate comprehensive mode - use the same implementation
		log.Printf("[ComprehensiveWorker] Running HTTP header scan (same as simple mode)")
		scanner := modules.NewHTTPHeaderScanner(target)
		return scanner.Run()

	case "xss":
		// Comprehensive XSS mode: STORED XSS ONLY
		// Fast mode covers Reflected + DOM XSS
		// Comprehensive mode focuses on deep Stored XSS testing (form discovery + submission)
		log.Printf("[ComprehensiveWorker] Running comprehensive XSS scan (Stored XSS with form discovery)")

		scanner := modules.NewStoredXSSScanner(target, w.browserPool)
		return scanner.Run()

	case "sql_injection":
		// Run SQL Injection scanner in COMPREHENSIVE mode
		// - Tests GET parameters AND POST forms
		// - Uses all 4 techniques: error-based, boolean blind, time-based blind, UNION-based
		// - Takes 2-3 minutes
		log.Printf("[ComprehensiveWorker] Running comprehensive SQL injection scan (all techniques)")
		scanner := modules.NewComprehensiveSQLInjectionScanner(target)
		return scanner.Run()

	default:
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

// runProgressiveComprehensiveScan runs comprehensive scan with PARALLEL EXECUTION + PROGRESSIVE SAVING
// NEW: Uses goroutines to run multiple scans simultaneously (2-3x faster!)
// Progressive saving: Results are saved as each scan completes
func (w *ComprehensiveWorker) runProgressiveComprehensiveScan(target string, taskID uint) ([]*models.TaskResult, error) {
	var allResults []*models.TaskResult
	var resultsMutex sync.Mutex  // Protect allResults from concurrent writes
	var progressMutex sync.Mutex // Protect progress updates

	// WaitGroup to track all goroutines
	var wg sync.WaitGroup

	// Channel to receive results from goroutines
	type scanResult struct {
		stageName string
		results   []*models.TaskResult
		err       error
	}
	resultsChan := make(chan scanResult, 6)

	// Progress tracker
	completedScans := 0
	totalScans := 6

	log.Printf("[ComprehensiveWorker] 🚀 Starting PARALLEL comprehensive scan (6 scans simultaneously)...")

	// PARALLEL STAGE 1: TCP Connect Scan (Essential)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 1] Starting TCP Connect Scan...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "tcp_connect"
		results, err := scanner.Run()

		resultsChan <- scanResult{"TCP Connect Scan", results, err}
	}()

	// PARALLEL STAGE 2: Version Detection (Essential)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 2] Starting Version Detection...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "version"
		results, err := scanner.Run()

		resultsChan <- scanResult{"Version Detection", results, err}
	}()

	// PARALLEL STAGE 3: Fast Scan (Verification)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 3] Starting Fast Scan...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "fast"
		results, err := scanner.Run()

		resultsChan <- scanResult{"Fast Scan", results, err}
	}()

	// PARALLEL STAGE 4: SYN Scan (May require admin)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 4] Starting SYN Scan...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "syn"
		results, err := scanner.Run()

		resultsChan <- scanResult{"SYN Scan", results, err}
	}()

	// PARALLEL STAGE 5: OS Detection (May require admin)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 5] Starting OS Detection...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "os"
		results, err := scanner.Run()

		resultsChan <- scanResult{"OS Detection", results, err}
	}()

	// PARALLEL STAGE 6: Dangerous Ports Check
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("[ComprehensiveWorker] [Goroutine 6] Starting Dangerous Ports Check...")

		scanner := modules.NewPortScanner(target)
		scanner.ScanType = "custom"
		scanner.Ports = "23,445,3389,5900,3306,5432,27017,6379,1433,1521"
		results, err := scanner.Run()

		resultsChan <- scanResult{"Dangerous Ports Check", results, err}
	}()

	// Close channel when all goroutines complete
	go func() {
		wg.Wait()
		close(resultsChan)
		log.Printf("[ComprehensiveWorker] ✅ All 6 scan goroutines completed")
	}()

	// Collect results as they arrive (progressive saving)
	for result := range resultsChan {
		if result.err != nil {
			log.Printf("[ComprehensiveWorker] ⚠️  %s failed: %v", result.stageName, result.err)
		} else {
			log.Printf("[ComprehensiveWorker] ✅ %s completed: %d results", result.stageName, len(result.results))

			// Save results immediately (progressive saving)
			w.saveResultsImmediately(taskID, result.results)

			// Add to allResults (thread-safe)
			resultsMutex.Lock()
			allResults = append(allResults, result.results...)
			resultsMutex.Unlock()
		}

		// Update progress (thread-safe)
		progressMutex.Lock()
		completedScans++
		progress := (float64(completedScans) / float64(totalScans)) * 100
		w.taskRepo.UpdateTaskProgress(taskID, progress)
		log.Printf("[ComprehensiveWorker] 📊 Progress: %d/%d scans complete (%.1f%%)", completedScans, totalScans, progress)
		progressMutex.Unlock()
	}

	log.Printf("[ComprehensiveWorker] 🎉 All parallel scans complete! Total unique results: %d", len(allResults))

	// Generate comprehensive summary report
	summaryResult := w.generateComprehensiveSummary(target, allResults)
	if summaryResult != nil {
		w.saveResultsImmediately(taskID, []*models.TaskResult{summaryResult})
		allResults = append(allResults, summaryResult)
	}

	return allResults, nil
}

// saveResultsImmediately saves results to database IMMEDIATELY after each stage
// This is key to the progressive approach - user sees results appear in real-time!
func (w *ComprehensiveWorker) saveResultsImmediately(taskID uint, results []*models.TaskResult) {
	for _, result := range results {
		result.TaskID = taskID
		err := w.taskRepo.CreateTaskResult(result)
		if err != nil {
			log.Printf("[ComprehensiveWorker] Failed to save result: %v", err)
		}
	}
	log.Printf("[ComprehensiveWorker] 💾 Saved %d results to database", len(results))
}

// saveErrorResult saves error result
func (w *ComprehensiveWorker) saveErrorResult(taskID uint, module string, err error) {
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
		log.Printf("[ComprehensiveWorker] Failed to save error result: %v", saveErr)
	}
}

// generateComprehensiveSummary creates a detailed summary report from all scan results
func (w *ComprehensiveWorker) generateComprehensiveSummary(target string, allResults []*models.TaskResult) *models.TaskResult {
	summary := make(map[string]interface{})

	// Track scan types and their results
	scanTypes := map[string]struct {
		name     string
		openPorts int
		ports     []int
	}{
		"SYN Scan":               {name: "SYN Scan", ports: []int{}},
		"TCP Connect Scan":       {name: "TCP Connect Scan", ports: []int{}},
		"Fast Scan":              {name: "Fast Scan", ports: []int{}},
		"Version Detection":      {name: "Version Detection", ports: []int{}},
		"Dangerous Ports Check":  {name: "Dangerous Ports Check", ports: []int{}},
	}

	// Service versions map
	serviceVersions := make(map[int]map[string]string) // port -> {service, product, version}

	// OS detection info
	var osName string
	var osAccuracy string

	// Track dangerous ports
	dangerousPorts := map[int]string{
		23:    "Telnet",
		445:   "SMB",
		3389:  "RDP",
		5900:  "VNC",
		3306:  "MySQL",
		5432:  "PostgreSQL",
		27017: "MongoDB",
		6379:  "Redis",
		1433:  "MS-SQL",
		1521:  "Oracle",
	}
	foundDangerousPorts := []string{}
	notExposedDangerousPorts := []string{}

	// Parse all results
	for _, result := range allResults {
		// Categorize by scan type based on title patterns
		if result.Title == "Port Scan Summary" {
			if scanType, ok := result.Evidence["scan_type"].(string); ok {
				switch scanType {
				case "syn":
					if openPorts, ok := result.Evidence["open_ports"].(int); ok {
						entry := scanTypes["SYN Scan"]
						entry.openPorts = openPorts
						scanTypes["SYN Scan"] = entry
					}
				case "tcp_connect":
					if openPorts, ok := result.Evidence["open_ports"].(int); ok {
						entry := scanTypes["TCP Connect Scan"]
						entry.openPorts = openPorts
						scanTypes["TCP Connect Scan"] = entry
					}
				case "fast":
					if openPorts, ok := result.Evidence["open_ports"].(int); ok {
						entry := scanTypes["Fast Scan"]
						entry.openPorts = openPorts
						scanTypes["Fast Scan"] = entry
					}
				case "custom":
					if openPorts, ok := result.Evidence["open_ports"].(int); ok {
						entry := scanTypes["Dangerous Ports Check"]
						entry.openPorts = openPorts
						scanTypes["Dangerous Ports Check"] = entry
					}
				}
			}
		}

		// Extract open port info
		if port, ok := result.Evidence["port"].(int); ok {
			if state, ok := result.Evidence["state"].(string); ok && state == "open" {
				// Track service versions
				if service, hasService := result.Evidence["service"].(string); hasService {
					if serviceVersions[port] == nil {
						serviceVersions[port] = make(map[string]string)
					}
					serviceVersions[port]["service"] = service

					if product, ok := result.Evidence["product"].(string); ok && product != "" {
						serviceVersions[port]["product"] = product
					}
					if version, ok := result.Evidence["version"].(string); ok && version != "" {
						serviceVersions[port]["version"] = version
					}
				}

				// Check if it's a dangerous port
				if serviceName, isDangerous := dangerousPorts[port]; isDangerous {
					foundDangerousPorts = append(foundDangerousPorts,
						fmt.Sprintf("%s (port %d)", serviceName, port))
				}
			}
		}

		// Extract OS detection
		if result.Title == "OS Detection" {
			if name, ok := result.Evidence["os_name"].(string); ok {
				osName = name
			}
			if accuracy, ok := result.Evidence["accuracy"].(string); ok {
				osAccuracy = accuracy
			}
		}
	}

	// Determine which dangerous ports are NOT exposed
	for port, serviceName := range dangerousPorts {
		found := false
		for _, foundPort := range foundDangerousPorts {
			if fmt.Sprintf("port %d", port) == foundPort ||
			   foundPort == fmt.Sprintf("%s (port %d)", serviceName, port) {
				found = true
				break
			}
		}
		if !found {
			notExposedDangerousPorts = append(notExposedDangerousPorts, serviceName)
		}
	}

	// Build summary description
	var descriptionParts []string
	descriptionParts = append(descriptionParts, "Open Ports Summary")

	// Add scan results
	if scanTypes["SYN Scan"].openPorts > 0 {
		descriptionParts = append(descriptionParts,
			fmt.Sprintf("SYN Scan: %d open ports", scanTypes["SYN Scan"].openPorts))
	}
	if scanTypes["TCP Connect Scan"].openPorts > 0 {
		descriptionParts = append(descriptionParts,
			fmt.Sprintf("TCP Connect Scan: %d open ports (verified)", scanTypes["TCP Connect Scan"].openPorts))
	}
	if scanTypes["Fast Scan"].openPorts > 0 {
		descriptionParts = append(descriptionParts,
			fmt.Sprintf("Fast Scan: %d open ports", scanTypes["Fast Scan"].openPorts))
	}

	// Add service versions
	if len(serviceVersions) > 0 {
		descriptionParts = append(descriptionParts, "\nService Versions:")
		for port, info := range serviceVersions {
			if product, ok := info["product"]; ok && product != "" {
				version := ""
				if v, ok := info["version"]; ok && v != "" {
					version = " " + v
				}
				descriptionParts = append(descriptionParts,
					fmt.Sprintf(" - Port %d: %s%s", port, product, version))
			}
		}
	}

	// Add OS detection
	if osName != "" {
		descriptionParts = append(descriptionParts, "\nOS Detection:")
		if osAccuracy != "" {
			descriptionParts = append(descriptionParts,
				fmt.Sprintf(" - %s (accuracy %s%%)", osName, osAccuracy))
		} else {
			descriptionParts = append(descriptionParts,
				fmt.Sprintf(" - %s", osName))
		}
	}

	// Add dangerous ports status
	descriptionParts = append(descriptionParts, "\nCustom Dangerous Ports Result:")
	if len(foundDangerousPorts) > 0 {
		descriptionParts = append(descriptionParts,
			fmt.Sprintf(" - ⚠️  EXPOSED: %s", foundDangerousPorts[0]))
		for i := 1; i < len(foundDangerousPorts); i++ {
			descriptionParts = append(descriptionParts,
				fmt.Sprintf("   %s", foundDangerousPorts[i]))
		}
	}
	if len(notExposedDangerousPorts) > 0 {
		notExposedStr := notExposedDangerousPorts[0]
		for i := 1; i < len(notExposedDangerousPorts) && i < 3; i++ {
			notExposedStr += ", " + notExposedDangerousPorts[i]
		}
		if len(notExposedDangerousPorts) > 3 {
			notExposedStr += fmt.Sprintf(" and %d more", len(notExposedDangerousPorts)-3)
		}
		descriptionParts = append(descriptionParts,
			fmt.Sprintf(" - ✓ Not exposed: %s", notExposedStr))
	}

	description := ""
	for _, part := range descriptionParts {
		if description != "" {
			description += "\n"
		}
		description += part
	}

	// Build evidence JSON
	summary["target"] = target
	summary["scan_types"] = map[string]interface{}{
		"syn_scan":         scanTypes["SYN Scan"].openPorts,
		"tcp_connect":      scanTypes["TCP Connect Scan"].openPorts,
		"fast_scan":        scanTypes["Fast Scan"].openPorts,
	}
	summary["service_versions"] = serviceVersions
	if osName != "" {
		summary["os_detection"] = map[string]string{
			"name":     osName,
			"accuracy": osAccuracy,
		}
	}
	summary["dangerous_ports_exposed"] = foundDangerousPorts
	summary["dangerous_ports_safe"] = notExposedDangerousPorts

	return &models.TaskResult{
		Module:      "port_scan",
		Title:       "Comprehensive Scan Summary Report",
		Description: description,
		Severity:    "info",
		Evidence:    models.JSONB(summary),
		Remediation: "Review all open ports, service versions, and exposed dangerous services. Apply security hardening measures for exposed services.",
	}
}
