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

// FormField represents a single input field in a form
type FormField struct {
	Name        string `json:"name"`
	Type        string `json:"type"`         // text, password, email, textarea, hidden, etc.
	Value       string `json:"value"`        // Default value
	Placeholder string `json:"placeholder"`  // Placeholder text
	Required    bool   `json:"required"`     // Is field required
	MaxLength   int    `json:"max_length"`   // Maximum length
	Pattern     string `json:"pattern"`      // Validation pattern
}

// DiscoveredForm represents a form found on the target
type DiscoveredForm struct {
	URL         string      `json:"url"`          // Page URL where form was found
	Action      string      `json:"action"`       // Form action attribute
	Method      string      `json:"method"`       // GET or POST
	Name        string      `json:"name"`         // Form name attribute
	ID          string      `json:"id"`           // Form ID attribute
	Fields      []FormField `json:"fields"`       // All input fields
	FieldCount  int         `json:"field_count"`  // Number of fields
	HasPassword bool        `json:"has_password"` // Contains password field
	HasFile     bool        `json:"has_file"`     // Contains file upload
}

// FormDiscovery performs form discovery on a target website
type FormDiscovery struct {
	Target      string
	MaxDepth    int              // Maximum crawl depth
	MaxPages    int              // Maximum pages to crawl
	Timeout     time.Duration
	BrowserPool *BrowserPool
	visitedURLs map[string]bool // Track visited URLs
	mutex       sync.Mutex
}

// NewFormDiscovery creates a new form discovery scanner
func NewFormDiscovery(target string, pool *BrowserPool) *FormDiscovery {
	return &FormDiscovery{
		Target:      target,
		MaxDepth:    2,              // Default: crawl 2 levels deep
		MaxPages:    20,             // Default: max 20 pages
		Timeout:     30 * time.Second,
		BrowserPool: pool,
		visitedURLs: make(map[string]bool),
	}
}

// Run executes form discovery
func (fd *FormDiscovery) Run() ([]*models.TaskResult, error) {
	var results []*models.TaskResult

	// Validate browser pool
	if fd.BrowserPool == nil {
		return []*models.TaskResult{
			{
				Module:      "form_discovery",
				Title:       "Browser Pool Not Initialized",
				Description: "Browser pool is required for form discovery",
				Severity:    "critical",
				Evidence: models.JSONB{
					"error": "BrowserPool is nil",
				},
				Remediation: "Initialize FormDiscovery with a valid BrowserPool",
			},
		}, nil
	}

	// Ensure target has proper URL scheme
	target := fd.Target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}

	// Parse target URL
	parsedURL, err := url.Parse(target)
	if err != nil {
		return []*models.TaskResult{
			{
				Module:      "form_discovery",
				Title:       "Invalid Target URL",
				Description: fmt.Sprintf("Failed to parse target URL: %v", err),
				Severity:    "critical",
				Evidence: models.JSONB{
					"error":  err.Error(),
					"target": fd.Target,
				},
				Remediation: "Provide a valid URL for form discovery",
			},
		}, nil
	}

	log.Printf("[FormDiscovery] Starting form discovery on %s (max depth: %d, max pages: %d)",
		target, fd.MaxDepth, fd.MaxPages)

	// Discover forms starting from the target URL
	discoveredForms := fd.crawlAndDiscoverForms(target, 0)

	log.Printf("[FormDiscovery] Discovery complete. Found %d forms across %d pages",
		len(discoveredForms), len(fd.visitedURLs))

	// Convert discovered forms to TaskResults
	if len(discoveredForms) == 0 {
		results = append(results, &models.TaskResult{
			Module:      "form_discovery",
			Title:       "No Forms Found",
			Description: fmt.Sprintf("No forms discovered on %s", target),
			Severity:    "info",
			Evidence: models.JSONB{
				"target":        target,
				"pages_crawled": len(fd.visitedURLs),
				"forms_found":   0,
			},
			Remediation: "Target site has no forms. Stored XSS testing not applicable.",
		})
	} else {
		// Create a result for each discovered form
		for i, form := range discoveredForms {
			severity := "info"
			if form.HasPassword {
				severity = "medium" // Login forms are interesting for XSS
			}

			// Create field summary
			fieldTypes := make(map[string]int)
			for _, field := range form.Fields {
				fieldTypes[field.Type]++
			}

			results = append(results, &models.TaskResult{
				Module:      "form_discovery",
				Title:       fmt.Sprintf("Form Discovered: %s", form.Name),
				Description: fmt.Sprintf("Found form on %s with %d fields (Method: %s, Action: %s)", form.URL, form.FieldCount, form.Method, form.Action),
				Severity:    severity,
				Evidence: models.JSONB{
					"form_index":    i + 1,
					"url":           form.URL,
					"action":        form.Action,
					"method":        form.Method,
					"form_name":     form.Name,
					"form_id":       form.ID,
					"field_count":   form.FieldCount,
					"fields":        form.Fields,
					"field_types":   fieldTypes,
					"has_password":  form.HasPassword,
					"has_file":      form.HasFile,
				},
				Remediation: "Test this form for stored XSS vulnerabilities by submitting malicious payloads",
			})
		}

		// Add summary
		results = append(results, fd.generateSummary(discoveredForms, target, parsedURL.String()))
	}

	return results, nil
}

// crawlAndDiscoverForms recursively crawls pages and discovers forms
func (fd *FormDiscovery) crawlAndDiscoverForms(pageURL string, depth int) []DiscoveredForm {
	var allForms []DiscoveredForm

	// Check depth limit
	if depth > fd.MaxDepth {
		return allForms
	}

	// Check if already visited
	fd.mutex.Lock()
	if fd.visitedURLs[pageURL] {
		fd.mutex.Unlock()
		return allForms
	}

	// Check page limit
	if len(fd.visitedURLs) >= fd.MaxPages {
		fd.mutex.Unlock()
		return allForms
	}

	// Mark as visited
	fd.visitedURLs[pageURL] = true
	fd.mutex.Unlock()

	log.Printf("[FormDiscovery] Crawling page (depth %d): %s", depth, pageURL)

	// Discover forms on this page
	forms, links := fd.discoverFormsOnPage(pageURL)
	allForms = append(allForms, forms...)

	log.Printf("[FormDiscovery] Found %d forms and %d links on %s", len(forms), len(links), pageURL)

	// Recursively crawl discovered links (only if we have room)
	for _, link := range links {
		fd.mutex.Lock()
		pagesVisited := len(fd.visitedURLs)
		fd.mutex.Unlock()

		if pagesVisited >= fd.MaxPages {
			break
		}

		// Crawl this link
		childForms := fd.crawlAndDiscoverForms(link, depth+1)
		allForms = append(allForms, childForms...)
	}

	return allForms
}

// discoverFormsOnPage discovers all forms on a single page
func (fd *FormDiscovery) discoverFormsOnPage(pageURL string) ([]DiscoveredForm, []string) {
	var forms []DiscoveredForm
	var links []string

	// Acquire browser from pool
	pooledBrowser, err := fd.BrowserPool.Acquire()
	if err != nil {
		log.Printf("[FormDiscovery] Failed to acquire browser: %v", err)
		return forms, links
	}
	defer fd.BrowserPool.Release(pooledBrowser)

	// Create new page
	page, err := pooledBrowser.GetNewPage()
	if err != nil {
		log.Printf("[FormDiscovery] Failed to create page: %v", err)
		return forms, links
	}
	defer page.Close()

	// Navigate to page
	_, err = page.Goto(pageURL, playwright.PageGotoOptions{
		Timeout:   playwright.Float(float64(fd.Timeout.Milliseconds())),
		WaitUntil: playwright.WaitUntilStateLoad,
	})
	if err != nil {
		log.Printf("[FormDiscovery] Failed to navigate to %s: %v", pageURL, err)
		return forms, links
	}

	// Wait for any JavaScript-generated forms to appear
	page.WaitForTimeout(300) // 300ms for JS to execute

	// Extract all forms using JavaScript
	formsData, err := page.Evaluate(`() => {
		const forms = [];
		const formElements = document.querySelectorAll('form');

		formElements.forEach((form, index) => {
			const fields = [];
			const inputs = form.querySelectorAll('input, textarea, select');

			inputs.forEach(input => {
				fields.push({
					name: input.name || input.id || '',
					type: input.type || input.tagName.toLowerCase(),
					value: input.value || '',
					placeholder: input.placeholder || '',
					required: input.required || false,
					max_length: input.maxLength > 0 ? input.maxLength : 0,
					pattern: input.pattern || ''
				});
			});

			forms.push({
				action: form.action || '',
				method: (form.method || 'GET').toUpperCase(),
				name: form.name || form.id || 'form-' + index,
				id: form.id || '',
				fields: fields
			});
		});

		return forms;
	}`)

	if err != nil {
		log.Printf("[FormDiscovery] Failed to extract forms: %v", err)
		return forms, links
	}

	// Parse forms data
	if formsArray, ok := formsData.([]interface{}); ok {
		for _, formData := range formsArray {
			if formMap, ok := formData.(map[string]interface{}); ok {
				form := fd.parseForm(formMap, pageURL)
				forms = append(forms, form)
			}
		}
	}

	// Extract links for crawling
	linksData, err := page.Evaluate(`() => {
		const links = [];
		const anchors = document.querySelectorAll('a[href]');
		anchors.forEach(a => {
			if (a.href && !a.href.startsWith('javascript:') && !a.href.startsWith('#')) {
				links.push(a.href);
			}
		});
		return links;
	}`)

	if err == nil {
		if linksArray, ok := linksData.([]interface{}); ok {
			for _, link := range linksArray {
				if linkStr, ok := link.(string); ok {
					// Only follow links on the same domain
					if fd.isSameDomain(pageURL, linkStr) {
						links = append(links, linkStr)
					}
				}
			}
		}
	}

	return forms, links
}

// parseForm converts JavaScript form data to DiscoveredForm struct
func (fd *FormDiscovery) parseForm(formMap map[string]interface{}, pageURL string) DiscoveredForm {
	form := DiscoveredForm{
		URL:    pageURL,
		Action: fd.getString(formMap, "action"),
		Method: fd.getString(formMap, "method"),
		Name:   fd.getString(formMap, "name"),
		ID:     fd.getString(formMap, "id"),
	}

	// Parse fields
	if fieldsData, ok := formMap["fields"].([]interface{}); ok {
		for _, fieldData := range fieldsData {
			if fieldMap, ok := fieldData.(map[string]interface{}); ok {
				field := FormField{
					Name:        fd.getString(fieldMap, "name"),
					Type:        fd.getString(fieldMap, "type"),
					Value:       fd.getString(fieldMap, "value"),
					Placeholder: fd.getString(fieldMap, "placeholder"),
					Required:    fd.getBool(fieldMap, "required"),
					MaxLength:   fd.getInt(fieldMap, "max_length"),
					Pattern:     fd.getString(fieldMap, "pattern"),
				}

				form.Fields = append(form.Fields, field)

				// Check for special field types
				if field.Type == "password" {
					form.HasPassword = true
				}
				if field.Type == "file" {
					form.HasFile = true
				}
			}
		}
	}

	form.FieldCount = len(form.Fields)
	return form
}

// Helper functions to safely extract values from maps
func (fd *FormDiscovery) getString(m map[string]interface{}, key string) string {
	if val, ok := m[key].(string); ok {
		return val
	}
	return ""
}

func (fd *FormDiscovery) getBool(m map[string]interface{}, key string) bool {
	if val, ok := m[key].(bool); ok {
		return val
	}
	return false
}

func (fd *FormDiscovery) getInt(m map[string]interface{}, key string) int {
	if val, ok := m[key].(float64); ok {
		return int(val)
	}
	return 0
}

// isSameDomain checks if two URLs are on the same domain
func (fd *FormDiscovery) isSameDomain(url1, url2 string) bool {
	u1, err1 := url.Parse(url1)
	u2, err2 := url.Parse(url2)

	if err1 != nil || err2 != nil {
		return false
	}

	return u1.Host == u2.Host
}

// generateSummary creates a summary of form discovery results
func (fd *FormDiscovery) generateSummary(forms []DiscoveredForm, target string, baseURL string) *models.TaskResult {
	totalForms := len(forms)
	totalFields := 0
	loginForms := 0
	uploadForms := 0
	uniquePages := make(map[string]bool)

	for _, form := range forms {
		totalFields += form.FieldCount
		if form.HasPassword {
			loginForms++
		}
		if form.HasFile {
			uploadForms++
		}
		uniquePages[form.URL] = true
	}

	description := fmt.Sprintf(
		"Form Discovery Summary\n"+
			"Total forms found: %d\n"+
			"Pages with forms: %d\n"+
			"Total input fields: %d\n"+
			"Login forms: %d\n"+
			"File upload forms: %d\n"+
			"Pages crawled: %d",
		totalForms,
		len(uniquePages),
		totalFields,
		loginForms,
		uploadForms,
		len(fd.visitedURLs),
	)

	return &models.TaskResult{
		Module:      "form_discovery",
		Title:       "Form Discovery Summary",
		Description: description,
		Severity:    "info",
		Evidence: models.JSONB{
			"target":             target,
			"base_url":           baseURL,
			"total_forms":        totalForms,
			"total_fields":       totalFields,
			"login_forms":        loginForms,
			"upload_forms":       uploadForms,
			"pages_with_forms":   len(uniquePages),
			"total_pages_crawled": len(fd.visitedURLs),
			"max_depth":          fd.MaxDepth,
			"max_pages":          fd.MaxPages,
		},
		Remediation: "Use discovered forms for stored XSS testing by submitting malicious payloads and checking for persistence",
	}
}
