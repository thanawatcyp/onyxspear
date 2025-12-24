package modules

import (
	"testing"
)

// TestFormDiscoveryCreation tests form discovery initialization
func TestFormDiscoveryCreation(t *testing.T) {
	// Create browser pool
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// Create form discovery
	fd := NewFormDiscovery("https://example.com", pool)
	if fd == nil {
		t.Fatal("FormDiscovery is nil")
	}

	if fd.BrowserPool == nil {
		t.Error("BrowserPool not set")
	}

	if fd.MaxDepth != 2 {
		t.Errorf("Expected MaxDepth=2, got %d", fd.MaxDepth)
	}

	if fd.MaxPages != 20 {
		t.Errorf("Expected MaxPages=20, got %d", fd.MaxPages)
	}

	t.Log("✓ Form discovery created successfully")
}

// TestFormDiscoveryNilPool tests nil pool handling
func TestFormDiscoveryNilPool(t *testing.T) {
	fd := NewFormDiscovery("https://example.com", nil)

	results, err := fd.Run()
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

// TestFormDiscoveryBasic tests basic form discovery
func TestFormDiscoveryBasic(t *testing.T) {
	// Create browser pool
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// Create form discovery with limited scope
	fd := NewFormDiscovery("https://example.com", pool)
	fd.MaxDepth = 0  // Only scan the main page
	fd.MaxPages = 1  // Only 1 page

	t.Log("Starting form discovery on example.com...")
	results, err := fd.Run()
	if err != nil {
		t.Fatalf("Form discovery failed: %v", err)
	}

	t.Logf("✓ Form discovery completed. Found %d results", len(results))

	// Verify we got a result (either forms or "no forms")
	foundResult := false
	for _, result := range results {
		if result.Title == "Form Discovery Summary" || result.Title == "No Forms Found" {
			foundResult = true
			t.Logf("✓ Result: %s", result.Title)
			t.Logf("  Description: %s", result.Description)
		}
	}

	if !foundResult {
		t.Error("Expected to find Form Discovery Summary or No Forms Found")
	}

	// Check pool stats
	stats := pool.Stats()
	t.Logf("✓ Browser pool stats: %+v", stats)
}
