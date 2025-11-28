package modules

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yourusername/onyxspear/models"
)

// HTTPHeaderScanner analyzes HTTP response headers for security issues
type HTTPHeaderScanner struct {
	Target  string
	Timeout time.Duration
}

// NewHTTPHeaderScanner creates a new HTTP header scanner instance
func NewHTTPHeaderScanner(target string) *HTTPHeaderScanner {
	return &HTTPHeaderScanner{
		Target:  target,
		Timeout: 10 * time.Second, // Default 10 second timeout
	}
}

// Run executes the HTTP header scan
func (hs *HTTPHeaderScanner) Run() ([]*models.TaskResult, error) {
	var results []*models.TaskResult

	// Ensure target has proper URL scheme
	target := hs.Target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		// Try HTTPS first (more secure)
		target = "https://" + target
	}

	// Make HTTP request
	client := &http.Client{
		Timeout: hs.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Don't follow redirects, we want to analyze the initial response
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get(target)
	if err != nil {
		// If HTTPS fails, try HTTP
		if strings.HasPrefix(target, "https://") {
			target = strings.Replace(target, "https://", "http://", 1)
			resp, err = client.Get(target)
			if err != nil {
				return []*models.TaskResult{
					{
						Module:      "http_header_scan",
						Title:       "Connection Failed",
						Description: fmt.Sprintf("Failed to connect to %s: %v", hs.Target, err),
						Severity:    "critical",
						Evidence: models.JSONB{
							"error":  err.Error(),
							"target": hs.Target,
						},
						Remediation: "Verify the target is accessible and responding to HTTP/HTTPS requests",
					},
				}, nil
			}
		} else {
			return []*models.TaskResult{
				{
					Module:      "http_header_scan",
					Title:       "Connection Failed",
					Description: fmt.Sprintf("Failed to connect to %s: %v", hs.Target, err),
					Severity:    "critical",
					Evidence: models.JSONB{
						"error":  err.Error(),
						"target": hs.Target,
					},
					Remediation: "Verify the target is accessible and responding to HTTP/HTTPS requests",
				},
			}, nil
		}
	}
	defer resp.Body.Close()

	// Analyze headers
	results = append(results, hs.analyzeSecurityHeaders(resp, target)...)
	results = append(results, hs.analyzeInformationDisclosure(resp, target)...)
	results = append(results, hs.analyzeCookieSecurity(resp, target)...)

	// Add summary
	results = append(results, hs.generateSummary(results, target, resp))

	return results, nil
}

// analyzeSecurityHeaders checks for missing or misconfigured security headers
func (hs *HTTPHeaderScanner) analyzeSecurityHeaders(resp *http.Response, target string) []*models.TaskResult {
	var results []*models.TaskResult

	// Check for Strict-Transport-Security (HSTS)
	hsts := resp.Header.Get("Strict-Transport-Security")
	if hsts == "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Missing HSTS Header",
			Description: "Strict-Transport-Security header is not set",
			Severity:    "medium",
			Evidence: models.JSONB{
				"header":  "Strict-Transport-Security",
				"value":   "",
				"url":     target,
				"missing": true,
			},
			Remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to force HTTPS connections",
		})
	} else {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "HSTS Header Present",
			Description: fmt.Sprintf("Strict-Transport-Security is configured: %s", hsts),
			Severity:    "info",
			Evidence: models.JSONB{
				"header": "Strict-Transport-Security",
				"value":  hsts,
				"url":    target,
			},
			Remediation: "Good security practice - HTTPS is enforced",
		})
	}

	// Check for X-Frame-Options (Clickjacking protection)
	xframe := resp.Header.Get("X-Frame-Options")
	if xframe == "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Missing X-Frame-Options Header",
			Description: "X-Frame-Options header is not set, site may be vulnerable to clickjacking",
			Severity:    "medium",
			Evidence: models.JSONB{
				"header":  "X-Frame-Options",
				"value":   "",
				"url":     target,
				"missing": true,
			},
			Remediation: "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking attacks",
		})
	} else {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "X-Frame-Options Header Present",
			Description: fmt.Sprintf("Clickjacking protection enabled: %s", xframe),
			Severity:    "info",
			Evidence: models.JSONB{
				"header": "X-Frame-Options",
				"value":  xframe,
				"url":    target,
			},
			Remediation: "Good security practice - clickjacking protection is enabled",
		})
	}

	// Check for Content-Security-Policy (CSP)
	csp := resp.Header.Get("Content-Security-Policy")
	if csp == "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Missing Content-Security-Policy Header",
			Description: "CSP header is not set, site may be vulnerable to XSS attacks",
			Severity:    "high",
			Evidence: models.JSONB{
				"header":  "Content-Security-Policy",
				"value":   "",
				"url":     target,
				"missing": true,
			},
			Remediation: "Add Content-Security-Policy header to prevent XSS attacks. Example: 'default-src 'self'; script-src 'self''",
		})
	} else {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Content-Security-Policy Header Present",
			Description: fmt.Sprintf("CSP is configured: %s", csp),
			Severity:    "info",
			Evidence: models.JSONB{
				"header": "Content-Security-Policy",
				"value":  csp,
				"url":    target,
			},
			Remediation: "Good security practice - XSS protection via CSP is enabled",
		})
	}

	// Check for X-Content-Type-Options
	xcto := resp.Header.Get("X-Content-Type-Options")
	if xcto == "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Missing X-Content-Type-Options Header",
			Description: "X-Content-Type-Options header is not set, browser may MIME-sniff responses",
			Severity:    "low",
			Evidence: models.JSONB{
				"header":  "X-Content-Type-Options",
				"value":   "",
				"url":     target,
				"missing": true,
			},
			Remediation: "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing",
		})
	} else {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "X-Content-Type-Options Header Present",
			Description: fmt.Sprintf("MIME-sniffing protection enabled: %s", xcto),
			Severity:    "info",
			Evidence: models.JSONB{
				"header": "X-Content-Type-Options",
				"value":  xcto,
				"url":    target,
			},
			Remediation: "Good security practice - MIME-sniffing is prevented",
		})
	}

	return results
}

// analyzeInformationDisclosure checks for headers that leak sensitive information
func (hs *HTTPHeaderScanner) analyzeInformationDisclosure(resp *http.Response, target string) []*models.TaskResult {
	var results []*models.TaskResult

	// Check for Server header
	server := resp.Header.Get("Server")
	if server != "" {
		severity := "low"
		// If version numbers are exposed, increase severity
		if strings.Contains(server, "/") {
			severity = "medium"
		}

		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "Server Header Exposes Information",
			Description: fmt.Sprintf("Server header reveals web server details: %s", server),
			Severity:    severity,
			Evidence: models.JSONB{
				"header": "Server",
				"value":  server,
				"url":    target,
			},
			Remediation: "Remove or obfuscate the Server header to avoid revealing server type and version",
		})
	}

	// Check for X-Powered-By header
	xpowered := resp.Header.Get("X-Powered-By")
	if xpowered != "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "X-Powered-By Header Exposes Technology Stack",
			Description: fmt.Sprintf("X-Powered-By header reveals technology stack: %s", xpowered),
			Severity:    "medium",
			Evidence: models.JSONB{
				"header": "X-Powered-By",
				"value":  xpowered,
				"url":    target,
			},
			Remediation: "Remove X-Powered-By header to avoid revealing the technology stack",
		})
	}

	// Check for X-AspNet-Version header
	aspnet := resp.Header.Get("X-AspNet-Version")
	if aspnet != "" {
		results = append(results, &models.TaskResult{
			Module:      "http_header_scan",
			Title:       "X-AspNet-Version Header Exposes Framework Version",
			Description: fmt.Sprintf("X-AspNet-Version header reveals ASP.NET version: %s", aspnet),
			Severity:    "medium",
			Evidence: models.JSONB{
				"header": "X-AspNet-Version",
				"value":  aspnet,
				"url":    target,
			},
			Remediation: "Remove X-AspNet-Version header in web.config: <httpRuntime enableVersionHeader='false' />",
		})
	}

	return results
}

// analyzeCookieSecurity checks cookie security attributes
func (hs *HTTPHeaderScanner) analyzeCookieSecurity(resp *http.Response, target string) []*models.TaskResult {
	var results []*models.TaskResult

	cookies := resp.Cookies()
	if len(cookies) == 0 {
		return results
	}

	for _, cookie := range cookies {
		issues := []string{}

		if !cookie.HttpOnly {
			issues = append(issues, "missing HttpOnly flag")
		}
		if !cookie.Secure && strings.HasPrefix(target, "https://") {
			issues = append(issues, "missing Secure flag")
		}
		if cookie.SameSite == http.SameSiteNoneMode || cookie.SameSite == http.SameSiteDefaultMode {
			issues = append(issues, "weak SameSite policy")
		}

		if len(issues) > 0 {
			results = append(results, &models.TaskResult{
				Module:      "http_header_scan",
				Title:       fmt.Sprintf("Insecure Cookie: %s", cookie.Name),
				Description: fmt.Sprintf("Cookie '%s' has security issues: %s", cookie.Name, strings.Join(issues, ", ")),
				Severity:    "medium",
				Evidence: models.JSONB{
					"cookie_name": cookie.Name,
					"issues":      issues,
					"httponly":    cookie.HttpOnly,
					"secure":      cookie.Secure,
					"samesite":    sameSiteToString(cookie.SameSite),
					"url":         target,
				},
				Remediation: "Set HttpOnly, Secure, and SameSite=Strict/Lax attributes on all cookies",
			})
		}
	}

	return results
}

// sameSiteToString converts http.SameSite to string
func sameSiteToString(sameSite http.SameSite) string {
	switch sameSite {
	case http.SameSiteDefaultMode:
		return "Default"
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return "Unknown"
	}
}

// generateSummary creates a summary of the HTTP header scan
func (hs *HTTPHeaderScanner) generateSummary(results []*models.TaskResult, target string, resp *http.Response) *models.TaskResult {
	missingHeaders := 0
	infoDisclosure := 0
	cookieIssues := 0

	for _, result := range results {
		if strings.Contains(result.Title, "Missing") {
			missingHeaders++
		}
		if strings.Contains(result.Title, "Exposes") {
			infoDisclosure++
		}
		if strings.Contains(result.Title, "Insecure Cookie") {
			cookieIssues++
		}
	}

	description := fmt.Sprintf(
		"HTTP Header Security Scan Summary\n"+
			"Missing security headers: %d\n"+
			"Information disclosure issues: %d\n"+
			"Cookie security issues: %d\n"+
			"Status code: %d\n"+
			"Protocol: %s",
		missingHeaders,
		infoDisclosure,
		cookieIssues,
		resp.StatusCode,
		resp.Proto,
	)

	severity := "info"
	if missingHeaders >= 3 || infoDisclosure >= 2 {
		severity = "high"
	} else if missingHeaders >= 2 || infoDisclosure >= 1 {
		severity = "medium"
	}

	return &models.TaskResult{
		Module:      "http_header_scan",
		Title:       "HTTP Header Scan Summary",
		Description: description,
		Severity:    severity,
		Evidence: models.JSONB{
			"url":                      target,
			"status_code":              resp.StatusCode,
			"protocol":                 resp.Proto,
			"missing_security_headers": missingHeaders,
			"information_disclosure":   infoDisclosure,
			"cookie_issues":            cookieIssues,
			"total_headers":            len(resp.Header),
		},
		Remediation: "Review and fix all security header issues to improve security posture",
	}
}
