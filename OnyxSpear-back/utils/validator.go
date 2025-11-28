package utils

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrInvalidTarget     = errors.New("invalid target format")
	ErrInvalidTargetType = errors.New("invalid target type")
	ErrEmptyTarget       = errors.New("target cannot be empty")
)

type TargetType string

const (
	TargetTypeURL    TargetType = "url"
	TargetTypeIP     TargetType = "ip"
	TargetTypeDomain TargetType = "domain"
)

type ValidatedTarget struct {
	Target     string
	TargetType TargetType
	Host       string
	Port       string
}

// ValidateTarget validates the target and determines its type
func ValidateTarget(target string) (*ValidatedTarget, error) {
	if target == "" {
		return nil, ErrEmptyTarget
	}

	target = strings.TrimSpace(target)

	// Try to parse as URL
	if validated, err := validateURL(target); err == nil {
		return validated, nil
	}

	// Try to parse as IP address
	if validated, err := validateIP(target); err == nil {
		return validated, nil
	}

	// Try to parse as domain
	if validated, err := validateDomain(target); err == nil {
		return validated, nil
	}

	return nil, ErrInvalidTarget
}

func validateURL(target string) (*ValidatedTarget, error) {
	// Add scheme if missing
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}

	parsedURL, err := url.Parse(target)
	if err != nil {
		return nil, err
	}

	if parsedURL.Host == "" {
		return nil, errors.New("URL missing host")
	}

	host, port, err := net.SplitHostPort(parsedURL.Host)
	if err != nil {
		// No port specified
		host = parsedURL.Host
		if parsedURL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	return &ValidatedTarget{
		Target:     parsedURL.String(),
		TargetType: TargetTypeURL,
		Host:       host,
		Port:       port,
	}, nil
}

func validateIP(target string) (*ValidatedTarget, error) {
	// Check if it has a port
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		// No port, just validate IP
		if ip := net.ParseIP(target); ip != nil {
			return &ValidatedTarget{
				Target:     target,
				TargetType: TargetTypeIP,
				Host:       target,
				Port:       "",
			}, nil
		}
		return nil, errors.New("invalid IP address")
	}

	// Validate IP with port
	if ip := net.ParseIP(host); ip != nil {
		return &ValidatedTarget{
			Target:     target,
			TargetType: TargetTypeIP,
			Host:       host,
			Port:       port,
		}, nil
	}

	return nil, errors.New("invalid IP address")
}

func validateDomain(target string) (*ValidatedTarget, error) {
	// Domain regex pattern
	domainPattern := `^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`
	domainRegex := regexp.MustCompile(domainPattern)

	// Check if it has a port
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		// No port, just validate domain
		if domainRegex.MatchString(target) {
			return &ValidatedTarget{
				Target:     target,
				TargetType: TargetTypeDomain,
				Host:       target,
				Port:       "",
			}, nil
		}
		return nil, errors.New("invalid domain format")
	}

	// Validate domain with port
	if domainRegex.MatchString(host) {
		return &ValidatedTarget{
			Target:     target,
			TargetType: TargetTypeDomain,
			Host:       host,
			Port:       port,
		}, nil
	}

	return nil, errors.New("invalid domain format")
}

// ValidateModules validates the requested security testing modules
func ValidateModules(modules []string) error {
	if len(modules) == 0 {
		return errors.New("at least one module must be specified")
	}

	validModules := map[string]bool{
		"port_scan":         true,
		"http_header_scan":  true,
		"xss":               true, // Phase 1: Basic Reflected XSS (ACTIVE)
		"vulnerability":     true,
		"sql_injection":     true,
		"csrf":              true,
		"auth_bypass":       true,
		"path_traversal":    true,
		"command_injection": true,
		"ssrf":              true,
		"xxe":               true,
		"idor":              true,
		"security_headers":  true,
		"ssl_tls":           true,
		"info_disclosure":   true,
	}

	for _, module := range modules {
		if !validModules[module] {
			return errors.New("invalid module: " + module)
		}
	}

	return nil
}
