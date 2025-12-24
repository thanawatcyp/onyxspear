package modules

import (
	"strings"
	"testing"
)

// TestStoredXSSCreation tests stored XSS scanner initialization
func TestStoredXSSCreation(t *testing.T) {
	// Create browser pool
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// Create stored XSS scanner
	scanner := NewStoredXSSScanner("https://example.com", pool)
	if scanner == nil {
		t.Fatal("StoredXSSScanner is nil")
	}

	if scanner.BrowserPool == nil {
		t.Error("BrowserPool not set")
	}

	if scanner.FormDiscovery == nil {
		t.Error("FormDiscovery not initialized")
	}

	if scanner.MaxPayloads != 5 {
		t.Errorf("Expected MaxPayloads=5, got %d", scanner.MaxPayloads)
	}

	payloads := scanner.StoredXSSPayloads()
	if len(payloads) == 0 {
		t.Error("No stored XSS payloads defined")
	} else {
		t.Logf("✓ Stored XSS scanner has %d payloads", len(payloads))
	}

	t.Log("✓ Stored XSS scanner created successfully")
}

// TestStoredXSSNilPool tests nil pool handling
func TestStoredXSSNilPool(t *testing.T) {
	scanner := NewStoredXSSScanner("https://example.com", nil)

	results, err := scanner.Run()
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if len(results) == 0 {
		t.Fatal("Expected error result for nil pool")
	}

	if results[0].Title != "Browser Pool Not Initialized" {
		t.Errorf("Expected 'Browser Pool Not Initialized' error, got: %s", results[0].Title)
	} else {
		t.Log("✓ Correctly detected nil browser pool")
	}
}

// TestStoredXSSPayloads tests payload generation
func TestStoredXSSPayloads(t *testing.T) {
	pool, err := NewBrowserPool(1)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	scanner := NewStoredXSSScanner("https://example.com", pool)
	payloads := scanner.StoredXSSPayloads()

	t.Logf("Stored XSS Payloads (%d total):", len(payloads))
	for i, payload := range payloads {
		t.Logf("  %d. %s", i+1, payload)
	}

	// Verify key payloads exist
	foundScript := false
	foundImg := false

	for _, payload := range payloads {
		if strings.Contains(payload, "<script>") {
			foundScript = true
		}
		if strings.Contains(payload, "<img") && strings.Contains(payload, "onerror") {
			foundImg = true
		}
	}

	if !foundScript {
		t.Error("Missing <script> payload")
	}
	if !foundImg {
		t.Error("Missing <img onerror> payload")
	}

	t.Log("✓ Payload validation passed")
}
