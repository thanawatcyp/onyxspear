package modules

import (
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/playwright-community/playwright-go"
	"github.com/yourusername/onyxspear/models"
)

// StoredXSSScanner performs stored XSS vulnerability testing
type StoredXSSScanner struct {
	Target        string
	BrowserPool   *BrowserPool
	Timeout       time.Duration
	FormDiscovery *FormDiscovery // Reuse form discovery
	MaxPayloads   int            // Maximum payloads to test per field
}

// NewStoredXSSScanner creates a new stored XSS scanner
func NewStoredXSSScanner(target string, pool *BrowserPool) *StoredXSSScanner {
	return &StoredXSSScanner{
		Target:        target,
		BrowserPool:   pool,
		Timeout:       30 * time.Second,
		FormDiscovery: NewFormDiscovery(target, pool),
		MaxPayloads:   5, // Test only 5 most effective payloads for stored XSS
	}
}

// StoredXSSPayloads returns payloads optimized for stored XSS detection
func (ss *StoredXSSScanner) StoredXSSPayloads() []string {
	return []string{
		// Basic and most reliable payloads for stored XSS
		"<script>alert('Stored-XSS')</script>",
		"<img src=x onerror=alert('Stored-XSS')>",
		"<svg onload=alert('Stored-XSS')>",

		// Event handlers that work in various contexts
		"<input onfocus=alert('Stored-XSS') autofocus>",
		"\"><script>alert('Stored-XSS')</script>",
	}
}

// Run executes the stored XSS scan
func (ss *StoredXSSScanner) Run() ([]*models.TaskResult, error) {
	var results []*models.TaskResult

	// Validate browser pool
	if ss.BrowserPool == nil {
		return []*models.TaskResult{
			{
				Module:      "stored_xss",
				Title:       "Browser Pool Not Initialized",
				Description: "Browser pool is required for stored XSS scanning",
				Severity:    "critical",
				Evidence: models.JSONB{
					"error": "BrowserPool is nil",
				},
				Remediation: "Initialize StoredXSSScanner with a valid BrowserPool",
			},
		}, nil
	}

	// Ensure target has proper URL scheme
	target := ss.Target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}

	// Parse target URL
	parsedURL, err := url.Parse(target)
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "stored_xss",
				Title:       "Invalid Target URL",
				Description: fmt.Sprintf("Failed to parse target URL: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error":  err.Error(),
					"target": ss.Target,
				},
				Remediation: "Provide a valid URL for stored XSS testing",
			},
		}, nil
	}

	log.Printf("[StoredXSS] Starting stored XSS scan on %s", target)

	// Step 1: Discover forms
	log.Printf("[StoredXSS] Step 1: Discovering forms...")
	ss.FormDiscovery.MaxDepth = 1  // Limit depth for faster scanning
	ss.FormDiscovery.MaxPages = 10 // Limit pages

	formResults, err := ss.FormDiscovery.Run()
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "stored_xss",
				Title:       "Form Discovery Failed",
				Description: fmt.Sprintf("Failed to discover forms: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error": err.Error(),
				},
				Remediation: "Check if target is accessible and contains forms",
			},
		}, nil
	}

	// Extract discovered forms from results
	var discoveredForms []DiscoveredForm
	for _, result := range formResults {
		if result.Module == "form_discovery" && result.Title != "Form Discovery Summary" && result.Title != "No Forms Found" {
			// Reconstruct form from evidence
			form := ss.reconstructFormFromEvidence(result.Evidence)
			if form != nil {
				discoveredForms = append(discoveredForms, *form)
			}
		}
	}

	if len(discoveredForms) == 0 {
		log.Printf("[StoredXSS] No forms found. Cannot test for stored XSS.")
		return []*models.TaskResult{
			{
				Module:      "stored_xss",
				Title:       "No Forms Found",
				Description: "No forms discovered on target. Stored XSS testing requires forms.",
				Severity:    "info",
				Evidence: models.JSONB{
					"target": target,
				},
				Remediation: "Target site has no forms. Stored XSS testing not applicable.",
			},
		}, nil
	}

	log.Printf("[StoredXSS] Found %d forms to test", len(discoveredForms))

	// Step 2: Test each form for stored XSS
	log.Printf("[StoredXSS] Step 2: Testing forms for stored XSS...")
	var vulnerabilities []*models.TaskResult
	var vulnMutex sync.Mutex
	var wg sync.WaitGroup

	// Limit concurrent form tests
	maxConcurrent := 3
	semaphore := make(chan struct{}, maxConcurrent)

	for i, form := range discoveredForms {
		wg.Add(1)
		formIndex := i
		currentForm := form

		go func() {
			defer wg.Done()

			// Acquire semaphore
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			log.Printf("[StoredXSS] Testing form %d/%d: %s", formIndex+1, len(discoveredForms), currentForm.Name)

			// Test this form
			formVulns := ss.testFormForStoredXSS(currentForm, parsedURL.String())

			if len(formVulns) > 0 {
				vulnMutex.Lock()
				vulnerabilities = append(vulnerabilities, formVulns...)
				vulnMutex.Unlock()
			}
		}()
	}

	wg.Wait()

	log.Printf("[StoredXSS] Scan complete. Found %d stored XSS vulnerabilities", len(vulnerabilities))

	// Combine results
	results = append(results, vulnerabilities...)
	results = append(results, ss.generateSummary(vulnerabilities, discoveredForms, target))

	return results, nil
}

// testFormForStoredXSS tests a single form for stored XSS vulnerabilities
func (ss *StoredXSSScanner) testFormForStoredXSS(form DiscoveredForm, baseURL string) []*models.TaskResult {
	var results []*models.TaskResult

	// Get payloads
	payloads := ss.StoredXSSPayloads()
	if len(payloads) > ss.MaxPayloads {
		payloads = payloads[:ss.MaxPayloads]
	}

	// Test each payload
	for _, payload := range payloads {
		// Test this payload on this form
		vulnerable, evidence := ss.submitAndCheckPayload(form, payload, baseURL)

		if vulnerable {
			results = append(results, &models.TaskResult{
				Module:      "stored_xss",
				Title:       fmt.Sprintf("Stored XSS in Form: %s", form.Name),
				Description: fmt.Sprintf("Stored XSS vulnerability found in form '%s'. Payload persists and executes when viewing the page.", form.Name),
				Severity:    "critical",
				Evidence: models.JSONB{
					"form_name":     form.Name,
					"form_url":      form.URL,
					"form_action":   form.Action,
					"form_method":   form.Method,
					"payload":       payload,
					"attack_type":   "stored_xss",
					"evidence":      evidence,
					"field_count":   form.FieldCount,
				},
				Remediation: "Sanitize and encode all user input before storing in database. Encode output when displaying stored data. Use Content Security Policy (CSP). Never trust user input.",
			})

			// Only report first vulnerability per form
			break
		}
	}

	return results
}

// submitAndCheckPayload submits a payload to a form and checks if it persists
func (ss *StoredXSSScanner) submitAndCheckPayload(form DiscoveredForm, payload string, baseURL string) (bool, string) {
	// Acquire browser from pool
	pooledBrowser, err := ss.BrowserPool.Acquire()
	if err != nil {
		log.Printf("[StoredXSS] Failed to acquire browser: %v", err)
		return false, ""
	}
	defer ss.BrowserPool.Release(pooledBrowser)

	// Create new page
	page, err := pooledBrowser.GetNewPage()
	if err != nil {
		log.Printf("[StoredXSS] Failed to create page: %v", err)
		return false, ""
	}
	defer page.Close()

	// Set up dialog listener to detect XSS
	alertDetected := false
	var alertMessage string

	page.OnDialog(func(dialog playwright.Dialog) {
		alertDetected = true
		alertMessage = dialog.Message()
		dialog.Dismiss()
	})

	// Navigate to form page
	_, err = page.Goto(form.URL, playwright.PageGotoOptions{
		Timeout:   playwright.Float(float64(ss.Timeout.Milliseconds())),
		WaitUntil: playwright.WaitUntilStateLoad,
	})
	if err != nil {
		log.Printf("[StoredXSS] Failed to navigate to form page: %v", err)
		return false, ""
	}

	page.WaitForTimeout(300)

	// Fill form with payload in all text fields
	fillScript := fmt.Sprintf(`(payload) => {
		const forms = document.querySelectorAll('form');
		let filled = false;

		forms.forEach(form => {
			// Match form by action or name
			const inputs = form.querySelectorAll('input[type="text"], input:not([type]), textarea');
			inputs.forEach(input => {
				if (input.type !== 'hidden' && input.type !== 'submit' && input.type !== 'button') {
					input.value = payload;
					filled = true;
				}
			});
		});

		return filled;
	}`)

	filled, err := page.Evaluate(fillScript, payload)
	if err != nil || !filled.(bool) {
		log.Printf("[StoredXSS] Could not fill form fields")
		return false, ""
	}

	// Submit the form
	submitScript := `() => {
		const forms = document.querySelectorAll('form');
		if (forms.length > 0) {
			forms[0].submit();
			return true;
		}
		return false;
	}`

	submitted, err := page.Evaluate(submitScript)
	if err != nil || !submitted.(bool) {
		log.Printf("[StoredXSS] Could not submit form")
		return false, ""
	}

	// Wait for navigation/response
	page.WaitForTimeout(2000) // 2 seconds for form submission

	// Check if alert was triggered immediately
	if alertDetected {
		return true, fmt.Sprintf("Alert detected immediately after form submission: %s", alertMessage)
	}

	// Navigate back to the form page to check if payload persists
	_, err = page.Goto(form.URL, playwright.PageGotoOptions{
		Timeout:   playwright.Float(float64(ss.Timeout.Milliseconds())),
		WaitUntil: playwright.WaitUntilStateLoad,
	})
	if err != nil {
		return false, ""
	}

	page.WaitForTimeout(300)

	// Check if alert triggered on page load (stored XSS executed)
	if alertDetected {
		return true, fmt.Sprintf("Stored XSS detected! Alert triggered on page reload: %s", alertMessage)
	}

	// Check if payload appears in page content
	content, err := page.Content()
	if err == nil {
		if strings.Contains(content, payload) {
			// Payload is stored! Check if it's in an executable context
			lowerContent := strings.ToLower(content)

			// Check for dangerous patterns
			if strings.Contains(lowerContent, "<script>") ||
				strings.Contains(lowerContent, "onerror=") ||
				strings.Contains(lowerContent, "onload=") {
				return true, "Payload stored in page and appears in executable context"
			}
		}
	}

	return false, ""
}

// reconstructFormFromEvidence reconstructs a DiscoveredForm from evidence data
func (ss *StoredXSSScanner) reconstructFormFromEvidence(evidence models.JSONB) *DiscoveredForm {
	form := &DiscoveredForm{}

	// Extract basic info
	if url, ok := evidence["url"].(string); ok {
		form.URL = url
	}
	if action, ok := evidence["action"].(string); ok {
		form.Action = action
	}
	if method, ok := evidence["method"].(string); ok {
		form.Method = method
	}
	if name, ok := evidence["form_name"].(string); ok {
		form.Name = name
	}
	if id, ok := evidence["form_id"].(string); ok {
		form.ID = id
	}
	if fieldCount, ok := evidence["field_count"].(float64); ok {
		form.FieldCount = int(fieldCount)
	} else if fieldCount, ok := evidence["field_count"].(int); ok {
		form.FieldCount = fieldCount
	}
	if hasPassword, ok := evidence["has_password"].(bool); ok {
		form.HasPassword = hasPassword
	}
	if hasFile, ok := evidence["has_file"].(bool); ok {
		form.HasFile = hasFile
	}

	// Extract fields
	if fieldsData, ok := evidence["fields"].([]interface{}); ok {
		for _, fieldData := range fieldsData {
			if fieldMap, ok := fieldData.(map[string]interface{}); ok {
				field := FormField{}

				if name, ok := fieldMap["name"].(string); ok {
					field.Name = name
				}
				if fieldType, ok := fieldMap["type"].(string); ok {
					field.Type = fieldType
				}
				if value, ok := fieldMap["value"].(string); ok {
					field.Value = value
				}
				if placeholder, ok := fieldMap["placeholder"].(string); ok {
					field.Placeholder = placeholder
				}
				if required, ok := fieldMap["required"].(bool); ok {
					field.Required = required
				}

				form.Fields = append(form.Fields, field)
			}
		}
	}

	// Validate we got essential data
	if form.URL == "" {
		return nil
	}

	return form
}

// generateSummary creates a summary of stored XSS scan results
func (ss *StoredXSSScanner) generateSummary(vulnerabilities []*models.TaskResult, forms []DiscoveredForm, target string) *models.TaskResult {
	vulnerableCount := len(vulnerabilities)
	totalForms := len(forms)

	severity := "info"
	if vulnerableCount > 0 {
		severity = "critical"
	}

	description := fmt.Sprintf(
		"Stored XSS Scan Summary (Phase 3: Stored XSS)\n"+
			"Total forms tested: %d\n"+
			"Vulnerable forms: %d\n"+
			"Total stored XSS found: %d\n"+
			"Scan type: Form-based stored XSS with persistence detection",
		totalForms,
		vulnerableCount,
		vulnerableCount,
	)

	return &models.TaskResult{
		Module:      "stored_xss",
		Title:       "Stored XSS Scan Summary",
		Description: description,
		Severity:    severity,
		Evidence: models.JSONB{
			"target":                 target,
			"total_forms_tested":     totalForms,
			"vulnerable_forms":       vulnerableCount,
			"total_vulnerabilities":  vulnerableCount,
			"scan_phase":             "Phase 3: Stored XSS",
			"techniques_used": []string{
				"Form discovery and crawling",
				"Automated form submission",
				"Payload persistence detection",
				"Browser-based XSS execution detection",
				"Content analysis for stored payloads",
			},
		},
		Remediation: "Fix all stored XSS vulnerabilities by implementing input validation, output encoding, and Content Security Policy (CSP). Never trust user input. Always encode output when displaying stored data.",
	}
}
