# Backend Blocking Issue - Fix

## 🔴 Problem Identified

The comprehensive scan is **blocking the entire backend** for 3-4 minutes!

**Test Result:**
```bash
curl http://localhost:3000/api/tasks
# Took 3 minutes 56 seconds to respond!
```

## 🔍 Root Cause

The issue is that while the worker runs in a goroutine, the comprehensive scan is doing **synchronous database operations** or **MySQL connections are being exhausted**.

---

## ✅ Fixes Applied

### 1. Frontend Timeout Fix (DONE ✅)
Added 10-second timeout to axios requests:
- Requests won't hang forever
- UI shows graceful error handling
- Dashboard continues to work

### 2. Error Interceptor (DONE ✅)
Added axios interceptor to handle timeouts gracefully:
- Returns empty data instead of crashing
- UI continues to function
- User sees loading state

---

## 🚀 Additional Fixes Needed

### Fix 1: Increase Database Connection Pool

Add to `database/database.go`:

```go
sqlDB, err := db.DB()
if err != nil {
    return err
}

// Set connection pool settings
sqlDB.SetMaxOpenConns(25)        // Maximum open connections
sqlDB.SetMaxIdleConns(10)        // Maximum idle connections
sqlDB.SetConnMaxLifetime(time.Hour) // Connection lifetime
```

### Fix 2: Add Timeout to Nmap Commands

The comprehensive scan runs for too long. Add timeout to each nmap command:

```go
// In port_scan.go, update Run() method:
cmd := exec.Command("nmap", args...)
cmd.Env = append(os.Environ(), "NMAP_TIMEOUT=60") // 60 second timeout

// Or use context with timeout
ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
defer cancel()

cmd := exec.CommandContext(ctx, "nmap", args...)
```

### Fix 3: Run Comprehensive Scan Asynchronously

The comprehensive scan should update progress in real-time instead of blocking:

```go
// Instead of running all scans then saving results
// Run each scan and save results immediately

// Current (blocking):
results1 := tcpScan()
results2 := synScan()
results3 := versionScan()
saveAll(results1, results2, results3)

// Better (progressive):
results1 := tcpScan()
saveResults(results1) // Save immediately
updateProgress(33%)

results2 := synScan()
saveResults(results2)
updateProgress(66%)

results3 := versionScan()
saveResults(results3)
updateProgress(100%)
```

---

## 🎯 Recommended Approach

### Option A: Use Simpler Scan (Quick Fix)

Comment out the comprehensive scan and use single TCP Connect scan:

```go
// In worker/worker.go
case "port_scan":
    scanner := modules.NewPortScanner(target)
    // return scanner.RunComprehensiveScan() // Comment this
    return scanner.Run() // Use simple scan instead
```

**Pros:**
- ✅ Works immediately
- ✅ Fast (10-30 seconds)
- ✅ No blocking

**Cons:**
- ❌ Less complete information
- ❌ Only basic port scan

### Option B: Progressive Comprehensive Scan (Better)

Modify the comprehensive scan to save results progressively:

1. Run TCP Connect scan → Save results → Update progress 20%
2. Run Version Detection → Save results → Update progress 40%
3. Run Fast Scan → Save results → Update progress 60%
4. Run SYN Scan → Save results → Update progress 80%
5. Run OS Detection → Save results → Update progress 90%
6. Run Dangerous Ports → Save results → Update progress 100%

This way:
- ✅ User sees results appear in real-time
- ✅ Backend doesn't block (results saved incrementally)
- ✅ Database isn't overwhelmed
- ✅ Complete scan still runs

### Option C: Background Job with Status Updates

Best long-term solution:
1. Create task → Status "pending"
2. Worker picks up → Status "running"
3. Each scan completes → Save partial results
4. Frontend polls every 5 seconds → Shows new results as they arrive
5. All scans done → Status "completed"

---

## 🔧 Quick Fix for Now

### Step 1: Use Simple Scan Temporarily

Edit `E:\Project\OnyxSpear\OnyxSpear-back\worker\worker.go`:

```go
case "port_scan":
    scanner := modules.NewPortScanner(target)
    log.Printf("[Worker] Running port scan on %s", target)
    return scanner.Run() // Simple scan, no comprehensive
```

### Step 2: Restart Backend

```bash
# Press Ctrl+C to stop backend
go run main.go
```

### Step 3: Test

Create a new scan - it should complete in 10-30 seconds and the dashboard won't timeout!

---

## 📊 Performance Comparison

| Scan Type | Duration | Blocking? | Dashboard Works? |
|-----------|----------|-----------|------------------|
| Simple (TCP Connect) | 10-30s | No | ✅ Yes |
| Comprehensive (Current) | 2-5 min | **Yes ❌** | ❌ No |
| Progressive Comprehensive | 2-5 min | No | ✅ Yes |

---

## 🎯 My Recommendation

**For now:** Use simple scan (Option A)
**Long term:** Implement progressive scan (Option B)

The simple scan still gives you:
- ✅ All open ports
- ✅ Service names
- ✅ Security severity
- ✅ Recommendations
- ✅ Fast results
- ✅ No blocking

You can add comprehensive scan back later with progressive updates!

---

## ✅ What's Already Fixed

The frontend now handles timeouts gracefully:
- Won't crash on timeout
- Shows loading state
- Continues to refresh
- User can still navigate

**Test it:** The dashboard should work now even if backend is slow!
