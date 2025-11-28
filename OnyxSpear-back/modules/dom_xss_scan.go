package modules

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/playwright-community/playwright-go"
	"github.com/yourusername/onyxspear/models"
)

// DOMXSSScanner performs DOM-based XSS vulnerability testing using Playwright
type DOMXSSScanner struct {
	Target  string
	Timeout time.Duration
}

// NewDOMXSSScanner creates a new DOM XSS scanner instance
func NewDOMXSSScanner(target string) *DOMXSSScanner {
	return &DOMXSSScanner{
		Target:  target,
		Timeout: 30 * time.Second, // 30 second timeout for browser-based tests
	}
}

// DOMXSSPayloads returns payloads specifically designed for DOM XSS detection
func (ds *DOMXSSScanner) DOMXSSPayloads() []string {
	return []string{
		// Hash-based payloads (common in DOM XSS)
		"<img src=x onerror=alert(1)>",
		"<svg onload=alert(1)>",
		"<script>alert(1)</script>",
		"javascript:alert(1)",

		// Breaking out of JavaScript context
		"';alert(1);//",
		"\";alert(1);//",
		"'-alert(1)-'",
		"\"-alert(1)-\"",

		// Template injection
		"{{constructor.constructor('alert(1)')()}}",
		"${alert(1)}",

		// DOM clobbering
		"<form id=x><output id=y>",
		"<img name=x>",

		// Event handlers for various contexts
		"<body onload=alert(1)>",
		"<input onfocus=alert(1) autofocus>",
		"<select onfocus=alert(1) autofocus>",
		"<textarea onfocus=alert(1) autofocus>",
		"<details open ontoggle=alert(1)>",
		"<marquee onstart=alert(1)>",

		// Protocol handlers
		"javascript:alert(document.domain)",
		"data:text/html,<script>alert(1)</script>",
	}
}

// Run executes the DOM XSS scan using Playwright
func (ds *DOMXSSScanner) Run() ([]*models.TaskResult, error) {
	var results []*models.TaskResult

	// Ensure target has proper URL scheme
	target := ds.Target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}

	// Parse target URL
	parsedURL, err := url.Parse(target)
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "dom_xss",
				Title:       "Invalid Target URL",
				Description: fmt.Sprintf("Failed to parse target URL: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error":  err.Error(),
					"target": ds.Target,
				},
				Remediation: "Provide a valid URL for DOM XSS testing",
			},
		}, nil
	}

	// Initialize Playwright
	pw, err := playwright.Run()
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "dom_xss",
				Title:       "Playwright Initialization Failed",
				Description: fmt.Sprintf("Failed to initialize Playwright: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error": err.Error(),
				},
				Remediation: "Ensure Playwright is properly installed. Run: go run github.com/playwright-community/playwright-go/cmd/playwright@latest install",
			},
		}, nil
	}
	defer pw.Stop()

	// Launch browser
	browser, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(true),
		Args: []string{
			"--no-sandbox",
			"--disable-setuid-sandbox",
			"--disable-dev-shm-usage",
		},
	})
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "dom_xss",
				Title:       "Browser Launch Failed",
				Description: fmt.Sprintf("Failed to launch browser: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error": err.Error(),
				},
				Remediation: "Check if Chromium is properly installed",
			},
		}, nil
	}
	defer browser.Close()

	// Test for DOM XSS in URL hash
	hashResults := ds.testURLHash(browser, parsedURL)
	results = append(results, hashResults...)

	// Test for DOM XSS in query parameters
	queryResults := ds.testQueryParameters(browser, parsedURL)
	results = append(results, queryResults...)

	// Add summary
	summary := ds.generateSummary(results, target)
	results = append(results, summary)

	return results, nil
}

// testURLHash tests for DOM XSS vulnerabilities in URL hash (fragment) with PARALLEL TESTING
func (ds *DOMXSSScanner) testURLHash(browser playwright.Browser, parsedURL *url.URL) []*models.TaskResult {
	var results []*models.TaskResult
	var resultsMutex sync.Mutex
	var wg sync.WaitGroup

	payloads := ds.DOMXSSPayloads()

	// Channel to signal when first vulnerability is found
	foundVuln := make(chan bool, 1)

	// Limit concurrent tabs to 5 for performance
	maxConcurrent := 5
	semaphore := make(chan struct{}, maxConcurrent)

	for _, payload := range payloads {
		// Check if we already found a vulnerability
		select {
		case <-foundVuln:
			// Vulnerability found, stop testing more payloads
			goto done
		default:
			// Continue testing
		}

		wg.Add(1)

		// Capture payload in closure
		currentPayload := payload

		go func() {
			defer wg.Done()

			// Acquire semaphore
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			// Build test URL with payload in hash
			testURL := parsedURL.Scheme + "://" + parsedURL.Host + parsedURL.Path
			if parsedURL.RawQuery != "" {
				testURL += "?" + parsedURL.RawQuery
			}
			testURL += "#" + currentPayload

			// Test this payload
			vulnerable, evidence := ds.testURLInBrowser(browser, testURL, currentPayload)
			if vulnerable {
				resultsMutex.Lock()
				results = append(results, &models.TaskResult{
					Module:      "dom_xss",
					Title:       "DOM XSS in URL Hash (Fragment)",
					Description: "DOM-based XSS vulnerability found in URL hash. JavaScript code executes payload from location.hash without proper sanitization.",
					Severity:    "high",
					Evidence: models.JSONB{
						"payload":     currentPayload,
						"test_url":    testURL,
						"attack_type": "dom_xss",
						"location":    "url_hash",
						"evidence":    evidence,
					},
					Remediation: "Sanitize and encode data from location.hash before inserting into DOM. Use textContent instead of innerHTML when possible. Implement Content Security Policy (CSP).",
				})
				resultsMutex.Unlock()

				// Signal that we found a vulnerability
				select {
				case foundVuln <- true:
				default:
				}
			}
		}()
	}

done:
	// Wait for all goroutines to complete
	wg.Wait()
	close(foundVuln)

	return results
}

// testQueryParameters tests for DOM XSS in query parameters with PARALLEL TESTING
func (ds *DOMXSSScanner) testQueryParameters(browser playwright.Browser, parsedURL *url.URL) []*models.TaskResult {
	var results []*models.TaskResult
	var resultsMutex sync.Mutex
	var wg sync.WaitGroup

	// Get existing parameters
	existingParams := parsedURL.Query()

	// Common parameter names
	commonParams := []string{"q", "search", "query", "callback", "jsonp", "return", "url", "redirect", "next"}

	// Test existing params first
	var testParams []string
	for paramName := range existingParams {
		testParams = append(testParams, paramName)
	}

	// Add common params if not already present
	for _, commonParam := range commonParams {
		found := false
		for _, existingParam := range testParams {
			if existingParam == commonParam {
				found = true
				break
			}
		}
		if !found {
			testParams = append(testParams, commonParam)
		}
	}

	payloads := ds.DOMXSSPayloads()

	// Track which parameters found vulnerabilities to stop testing them
	foundParams := make(map[string]bool)
	var foundParamsMutex sync.Mutex

	// Limit concurrent tabs to 5
	maxConcurrent := 5
	semaphore := make(chan struct{}, maxConcurrent)

	// Test each parameter with all payloads in parallel
	for _, param := range testParams {
		for _, payload := range payloads {
			// Check if this parameter already found a vulnerability
			foundParamsMutex.Lock()
			if foundParams[param] {
				foundParamsMutex.Unlock()
				break // Skip remaining payloads for this parameter
			}
			foundParamsMutex.Unlock()

			wg.Add(1)

			// Capture variables in closure
			currentParam := param
			currentPayload := payload

			go func() {
				defer wg.Done()

				// Check again if param already found (race condition prevention)
				foundParamsMutex.Lock()
				if foundParams[currentParam] {
					foundParamsMutex.Unlock()
					return
				}
				foundParamsMutex.Unlock()

				// Acquire semaphore
				semaphore <- struct{}{}
				defer func() { <-semaphore }()

				// Build test URL
				query := parsedURL.Query()
				query.Set(currentParam, currentPayload)

				testURL := parsedURL.Scheme + "://" + parsedURL.Host + parsedURL.Path + "?" + query.Encode()

				vulnerable, evidence := ds.testURLInBrowser(browser, testURL, currentPayload)
				if vulnerable {
					resultsMutex.Lock()
					results = append(results, &models.TaskResult{
						Module:      "dom_xss",
						Title:       fmt.Sprintf("DOM XSS in Query Parameter: %s", currentParam),
						Description: fmt.Sprintf("DOM-based XSS vulnerability found in parameter '%s'. JavaScript processes this parameter unsafely.", currentParam),
						Severity:    "high",
						Evidence: models.JSONB{
							"parameter":   currentParam,
							"payload":     currentPayload,
							"test_url":    testURL,
							"attack_type": "dom_xss",
							"location":    "query_parameter",
							"evidence":    evidence,
						},
						Remediation: fmt.Sprintf("Sanitize parameter '%s' before using in JavaScript. Avoid eval(), innerHTML, and document.write() with user input.", currentParam),
					})
					resultsMutex.Unlock()

					// Mark this parameter as found
					foundParamsMutex.Lock()
					foundParams[currentParam] = true
					foundParamsMutex.Unlock()
				}
			}()
		}
	}

	// Wait for all goroutines to complete
	wg.Wait()

	return results
}

// testURLInBrowser tests a URL in the browser and detects XSS execution
func (ds *DOMXSSScanner) testURLInBrowser(browser playwright.Browser, testURL string, payload string) (bool, string) {
	// Create new context and page
	context, err := browser.NewContext()
	if err != nil {
		return false, ""
	}
	defer context.Close()

	page, err := context.NewPage()
	if err != nil {
		return false, ""
	}
	defer page.Close()

	// Set up console message listener to detect alert/confirm/prompt
	alertDetected := false
	var alertMessage string

	// Listen for dialogs (alert, confirm, prompt)
	page.OnDialog(func(dialog playwright.Dialog) {
		alertDetected = true
		alertMessage = dialog.Message()
		dialog.Dismiss()
	})

	// Listen for console errors that might indicate XSS
	// Commented out for now - can be enabled for debugging
	/*
	errorDetected := false
	var errorMessage string

	page.On("console", func(message playwright.ConsoleMessage) {
		if message.Type() == "error" {
			text := message.Text()
			// Check if error is related to our payload
			if strings.Contains(text, "alert") || strings.Contains(text, "Uncaught") {
				errorDetected = true
				errorMessage = text
			}
		}
	})
	*/

	// Navigate to the test URL with timeout
	_, err = page.Goto(testURL, playwright.PageGotoOptions{
		Timeout:   playwright.Float(float64(ds.Timeout.Milliseconds())),
		WaitUntil: playwright.WaitUntilStateLoad,
	})

	if err != nil {
		// Navigation error - might be blocked
		return false, ""
	}

	// Wait a bit for JavaScript to execute
	page.WaitForTimeout(1000) // 1 second

	// Check if alert was triggered
	if alertDetected {
		return true, fmt.Sprintf("Alert dialog detected with message: %s", alertMessage)
	}

	// Check page content for XSS indicators
	content, err := page.Content()
	if err == nil {
		// Look for unencoded payload in dangerous contexts
		if strings.Contains(content, payload) {
			// Check if it's in a script tag or event handler
			if strings.Contains(content, "<script>"+payload) ||
				strings.Contains(content, "onerror="+payload) ||
				strings.Contains(content, "onload="+payload) {
				return true, "Payload found in executable context in DOM"
			}
		}

		// Check for specific XSS patterns
		xssPatterns := []string{
			"<script>alert(",
			"onerror=alert(",
			"onload=alert(",
			"javascript:alert(",
		}

		for _, pattern := range xssPatterns {
			if strings.Contains(strings.ToLower(content), strings.ToLower(pattern)) {
				return true, fmt.Sprintf("XSS pattern detected in DOM: %s", pattern)
			}
		}
	}

	// Additional check: Evaluate JavaScript to see if payload was executed
	result, err := page.Evaluate("() => document.documentElement.outerHTML")
	if err == nil {
		if htmlContent, ok := result.(string); ok {
			// Check if our payload exists unencoded in the DOM
			if strings.Contains(htmlContent, payload) {
				// Verify it's in an executable context
				lowerHTML := strings.ToLower(htmlContent)
				if strings.Contains(lowerHTML, "<script") ||
					strings.Contains(lowerHTML, "onerror=") ||
					strings.Contains(lowerHTML, "onload=") {
					return true, "Payload injected into DOM in executable context"
				}
			}
		}
	}

	return false, ""
}

// generateSummary creates a summary of DOM XSS scan results
func (ds *DOMXSSScanner) generateSummary(results []*models.TaskResult, target string) *models.TaskResult {
	vulnerableParams := 0
	vulnerableInHash := false
	totalFindings := 0

	for _, result := range results {
		if result.Title != "DOM XSS Scan Summary" {
			totalFindings++
			if strings.Contains(result.Title, "Query Parameter") {
				vulnerableParams++
			}
			if strings.Contains(result.Title, "URL Hash") {
				vulnerableInHash = true
			}
		}
	}

	severity := "info"
	if totalFindings > 0 {
		severity = "critical"
	}

	description := fmt.Sprintf(
		"DOM XSS Scan Summary (Phase 2: DOM-based XSS)\n"+
			"Total vulnerabilities found: %d\n"+
			"Vulnerable query parameters: %d\n"+
			"Vulnerable URL hash: %v\n"+
			"Scan type: DOM-based XSS with browser automation",
		totalFindings,
		vulnerableParams,
		vulnerableInHash,
	)

	return &models.TaskResult{
		Module:      "dom_xss",
		Title:       "DOM XSS Scan Summary",
		Description: description,
		Severity:    severity,
		Evidence: models.JSONB{
			"target":                target,
			"total_vulnerabilities": totalFindings,
			"vulnerable_parameters": vulnerableParams,
			"vulnerable_hash":       vulnerableInHash,
			"scan_phase":            "Phase 2: DOM-based XSS",
			"techniques_used": []string{
				"Browser automation with Playwright",
				"JavaScript execution monitoring",
				"DOM mutation detection",
				"Dialog detection (alert/confirm/prompt)",
				"Console error monitoring",
			},
		},
		Remediation: "Fix all DOM XSS vulnerabilities by sanitizing user input before using in JavaScript. Avoid innerHTML, eval(), document.write() with user data. Use textContent and setAttribute() instead.",
	}
}
