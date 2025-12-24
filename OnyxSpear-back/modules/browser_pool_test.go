package modules

import (
	"sync"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
)

// TestNewBrowserPool tests basic pool creation
func TestNewBrowserPool(t *testing.T) {
	pool, err := NewBrowserPool(3)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	stats := pool.Stats()
	if stats["max_browsers"] != 3 {
		t.Errorf("Expected max_browsers=3, got %d", stats["max_browsers"])
	}

	t.Logf("✓ Browser pool created successfully with max_browsers=%d", stats["max_browsers"])
}

// TestAcquireRelease tests basic acquire and release cycle
func TestAcquireRelease(t *testing.T) {
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// Acquire browser
	t.Log("Acquiring browser...")
	browser, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Failed to acquire browser: %v", err)
	}

	if browser == nil {
		t.Fatal("Acquired browser is nil")
	}

	if browser.Browser == nil {
		t.Fatal("Browser instance is nil")
	}

	if browser.Page == nil {
		t.Fatal("Page instance is nil")
	}

	t.Logf("✓ Browser acquired: ID=%s", browser.ID)

	// Test navigation
	t.Log("Testing navigation to example.com...")
	_, err = browser.Page.Goto("https://example.com", playwright.PageGotoOptions{})
	if err != nil {
		t.Errorf("Failed to navigate: %v", err)
	} else {
		t.Log("✓ Navigation successful")
	}

	// Release browser
	t.Log("Releasing browser...")
	pool.Release(browser)

	stats := pool.Stats()
	t.Logf("✓ Browser released. Stats: %+v", stats)
}

// TestBrowserReuse tests that browsers are reused from the pool
func TestBrowserReuse(t *testing.T) {
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// First acquisition
	browser1, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Failed to acquire first browser: %v", err)
	}
	firstID := browser1.ID
	t.Logf("First browser ID: %s", firstID)

	pool.Release(browser1)

	// Second acquisition - should reuse the same browser
	browser2, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Failed to acquire second browser: %v", err)
	}
	secondID := browser2.ID
	t.Logf("Second browser ID: %s", secondID)

	if firstID != secondID {
		t.Errorf("Expected browser to be reused. First ID: %s, Second ID: %s", firstID, secondID)
	} else {
		t.Logf("✓ Browser successfully reused (ID: %s)", secondID)
	}

	pool.Release(browser2)
}

// TestConcurrentAcquire tests concurrent browser acquisition
func TestConcurrentAcquire(t *testing.T) {
	pool, err := NewBrowserPool(5)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	numWorkers := 10
	var wg sync.WaitGroup

	t.Logf("Starting %d concurrent workers...", numWorkers)

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		workerID := i

		go func() {
			defer wg.Done()

			// Acquire browser
			browser, err := pool.Acquire()
			if err != nil {
				t.Errorf("Worker %d: Failed to acquire browser: %v", workerID, err)
				return
			}

			t.Logf("Worker %d: Acquired browser %s", workerID, browser.ID)

			// Simulate work
			_, err = browser.Page.Goto("https://example.com", playwright.PageGotoOptions{})
			if err != nil {
				t.Logf("Worker %d: Navigation warning: %v", workerID, err)
			}

			time.Sleep(100 * time.Millisecond)

			// Release browser
			pool.Release(browser)
			t.Logf("Worker %d: Released browser %s", workerID, browser.ID)
		}()
	}

	wg.Wait()

	stats := pool.Stats()
	t.Logf("✓ Concurrent test complete. Final stats: %+v", stats)

	if stats["total_created"].(int) > 5 {
		t.Errorf("Expected max 5 browsers created, got %d", stats["total_created"])
	} else {
		t.Logf("✓ Browser pool correctly limited to %d browsers", stats["total_created"])
	}
}

// TestHealthCheck tests browser health checking
func TestHealthCheck(t *testing.T) {
	pool, err := NewBrowserPool(1)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	browser, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Failed to acquire browser: %v", err)
	}

	// Check health
	healthy := pool.checkHealth(browser)
	if !healthy {
		t.Error("Browser should be healthy after acquisition")
	} else {
		t.Log("✓ Browser is healthy")
	}

	pool.Release(browser)
}

// TestGetNewPage tests creating multiple pages in a browser context
func TestGetNewPage(t *testing.T) {
	pool, err := NewBrowserPool(1)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	browser, err := pool.Acquire()
	if err != nil {
		t.Fatalf("Failed to acquire browser: %v", err)
	}
	defer pool.Release(browser)

	// Create additional page
	t.Log("Creating new page in browser context...")
	newPage, err := browser.GetNewPage()
	if err != nil {
		t.Fatalf("Failed to create new page: %v", err)
	}
	defer newPage.Close()

	// Test navigation on new page
	_, err = newPage.Goto("https://example.com", playwright.PageGotoOptions{})
	if err != nil {
		t.Errorf("Failed to navigate new page: %v", err)
	} else {
		t.Log("✓ New page created and navigation successful")
	}
}

// TestBrowserPoolStats tests statistics tracking
func TestBrowserPoolStats(t *testing.T) {
	pool, err := NewBrowserPool(3)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	// Initial stats
	stats := pool.Stats()
	t.Logf("Initial stats: %+v", stats)

	// Acquire and release
	browser1, _ := pool.Acquire()
	browser2, _ := pool.Acquire()

	stats = pool.Stats()
	t.Logf("After acquiring 2: %+v", stats)

	pool.Release(browser1)
	stats = pool.Stats()
	t.Logf("After releasing 1: %+v", stats)

	pool.Release(browser2)
	stats = pool.Stats()
	t.Logf("After releasing 2: %+v", stats)

	if stats["total_created"].(int) != 2 {
		t.Errorf("Expected 2 browsers created, got %d", stats["total_created"])
	}

	if stats["total_released"].(int) != 2 {
		t.Errorf("Expected 2 browsers released, got %d", stats["total_released"])
	}

	t.Log("✓ Statistics tracking correct")
}

// TestPoolClose tests proper cleanup when closing the pool
func TestPoolClose(t *testing.T) {
	pool, err := NewBrowserPool(2)
	if err != nil {
		t.Fatalf("Failed to create browser pool: %v", err)
	}

	browser1, _ := pool.Acquire()
	browser2, _ := pool.Acquire()
	pool.Release(browser1)
	pool.Release(browser2)

	t.Log("Closing pool...")
	pool.Close()

	stats := pool.Stats()
	t.Logf("Stats after close: %+v", stats)

	// Try to acquire after close - should fail
	_, err = pool.Acquire()
	if err == nil {
		t.Error("Expected error when acquiring from closed pool")
	} else {
		t.Logf("✓ Correctly rejected acquire after close: %v", err)
	}
}

// BenchmarkAcquireRelease benchmarks acquire/release performance
func BenchmarkAcquireRelease(b *testing.B) {
	pool, err := NewBrowserPool(5)
	if err != nil {
		b.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		browser, err := pool.Acquire()
		if err != nil {
			b.Fatalf("Failed to acquire browser: %v", err)
		}
		pool.Release(browser)
	}
}

// BenchmarkConcurrentAcquireRelease benchmarks concurrent usage
func BenchmarkConcurrentAcquireRelease(b *testing.B) {
	pool, err := NewBrowserPool(5)
	if err != nil {
		b.Fatalf("Failed to create browser pool: %v", err)
	}
	defer pool.Close()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			browser, err := pool.Acquire()
			if err != nil {
				b.Errorf("Failed to acquire browser: %v", err)
				continue
			}
			pool.Release(browser)
		}
	})
}
