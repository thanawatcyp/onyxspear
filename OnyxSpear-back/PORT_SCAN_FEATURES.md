# Port Scanner - Current Features

## ✅ What's Implemented Now

### **1. Common Scan (DEFAULT)** ⭐
**Status:** ✅ Fully Working
**Command:** `nmap -oX - <target>`
**What it does:**
- Scans top 1000 most common ports
- Fast and reliable
- Good for initial reconnaissance
- **This is the default when you create a task**

**Nmap equivalent:** Just `nmap scanme.nmap.org`

---

### **2. TCP Connect Scan**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -sT -oX - <target>`
**What it does:**
- Full TCP three-way handshake
- More accurate than half-open scans
- Works without admin/root privileges
- Slower but reliable
- Logs may be created on target side

**Nmap equivalent:** `nmap -sT scanme.nmap.org`

---

### **3. SYN Scan (Stealth Scan)**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -sS -oX - <target>`
**What it does:**
- Half-open scan (doesn't complete TCP handshake)
- Faster than TCP connect
- More stealthy
- **⚠️ Requires admin/root privileges**
- Uses raw sockets

**Nmap equivalent:** `nmap -sS scanme.nmap.org`
**Note:** On Windows, run as Administrator

---

### **4. Version Detection**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -sV -oX - <target>`
**What it does:**
- Detects service versions
- Identifies software running on open ports
- Example: "Apache 2.4.41", "OpenSSH 8.2"
- Takes longer than basic scan
- Very useful for vulnerability assessment

**Nmap equivalent:** `nmap -sV scanme.nmap.org`

---

### **5. OS Detection**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -O -oX - <target>`
**What it does:**
- Detects operating system
- Shows OS accuracy percentage
- Example: "Linux 3.x-4.x (96% accuracy)"
- **⚠️ Requires admin/root privileges**

**Nmap equivalent:** `nmap -O scanme.nmap.org`

---

### **6. Fast Scan**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -F -oX - <target>`
**What it does:**
- Scans only top 100 ports (instead of 1000)
- Very fast
- Good for quick checks
- May miss uncommon services

**Nmap equivalent:** `nmap -F scanme.nmap.org`

---

### **7. Custom Port List**
**Status:** ✅ Code Ready (NOT EXPOSED via API yet)
**Command:** `nmap -p <ports> -oX - <target>`
**What it does:**
- Scan specific ports
- Examples:
  - Single port: `80`
  - Multiple ports: `80,443,22`
  - Port range: `1-1000`
  - Mixed: `22,80-100,443,8000-9000`

**Nmap equivalent:** `nmap -p 80,443,22 scanme.nmap.org`

---

## 📊 What Each Scan Returns

All scans return:
- ✅ **Open ports** with port numbers
- ✅ **Service names** (SSH, HTTP, MySQL, etc.)
- ✅ **Protocol** (TCP/UDP)
- ✅ **Security severity** (critical/high/medium/low/info)
- ✅ **Recommendations** for each finding
- ✅ **Evidence** (detailed port info)

**Additional for specific scans:**
- **Version Detection:** Service product & version
- **OS Detection:** Operating system name & accuracy

---

## 🔧 Current Limitation

**Problem:** Right now, you can ONLY use "common scan" because:
1. The API doesn't accept `scan_type` parameter yet
2. The scanner is hardcoded to use `ScanType: "common"`

**What you can do NOW:**
```bash
# This works ✅
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"]}'

# Result: Common scan (top 1000 ports)
```

**What you CANNOT do yet:**
```bash
# This won't work ❌ (scan_type is ignored)
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "version"}'
```

---

## 🚀 How to Enable All Scan Types

To make all 7 scan types work, we need to:

### **Step 1: Update the API**
Modify `services/task_service.go` to accept `scan_type` and `ports` parameters:
```go
type CreateTaskRequest struct {
    Target   string   `json:"target"`
    Modules  []string `json:"modules"`
    ScanType string   `json:"scan_type"` // NEW
    Ports    string   `json:"ports"`     // NEW (for custom scan)
}
```

### **Step 2: Update the Task Model**
Modify `models/task.go` to store scan configuration:
```go
type Task struct {
    // ... existing fields ...
    ScanType string `json:"scan_type" gorm:"type:varchar(50)"`
    Ports    string `json:"ports" gorm:"type:varchar(255)"`
}
```

### **Step 3: Update the Worker**
Modify `worker/worker.go` to pass scan type to the scanner:
```go
scanner := modules.NewPortScanner(host)
scanner.ScanType = scanType // from task metadata
scanner.Ports = ports       // from task metadata
```

### **Step 4: Update the Queue/Job**
Modify `queue/queue.go` to include scan config:
```go
type Job struct {
    TaskID    uint     `json:"task_id"`
    Target    string   `json:"target"`
    Modules   []string `json:"modules"`
    ScanType  string   `json:"scan_type"`  // NEW
    Ports     string   `json:"ports"`      // NEW
}
```

---

## 📝 Test Cases (Once Enabled)

### Test 1: Common Scan (Current Default)
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"]}'
```
**Result:** Top 1000 ports scanned

---

### Test 2: Fast Scan
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "fast"}'
```
**Result:** Top 100 ports scanned (faster)

---

### Test 3: Version Detection
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "version"}'
```
**Result:** Ports + service versions (e.g., "OpenSSH 6.6.1p1")

---

### Test 4: Custom Ports
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "custom", "ports": "22,80,443"}'
```
**Result:** Only ports 22, 80, and 443 scanned

---

### Test 5: OS Detection (Requires Admin)
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "os"}'
```
**Result:** Ports + operating system detection

---

### Test 6: SYN Scan (Requires Admin)
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "modules": ["port_scan"], "scan_type": "syn"}'
```
**Result:** Stealth half-open scan

---

## 🎯 Summary

| Scan Type | Status | Speed | Accuracy | Requires Admin | Can Use Now |
|-----------|--------|-------|----------|----------------|-------------|
| Common | ✅ Working | Medium | Good | No | ✅ YES |
| TCP Connect | ✅ Ready | Slow | Very Good | No | ❌ No (API needed) |
| SYN Scan | ✅ Ready | Fast | Good | **Yes** | ❌ No (API needed) |
| Version | ✅ Ready | Slow | Excellent | No | ❌ No (API needed) |
| OS Detection | ✅ Ready | Medium | Good | **Yes** | ❌ No (API needed) |
| Fast Scan | ✅ Ready | Very Fast | Fair | No | ❌ No (API needed) |
| Custom Ports | ✅ Ready | Varies | Excellent | No | ❌ No (API needed) |

---

## ⚡ Quick Start (Current Features)

**Right now, you can:**
1. ✅ Start the server: `go run main.go`
2. ✅ Create a port scan task (common scan only)
3. ✅ View results with severity levels
4. ✅ Get security recommendations
5. ✅ Scan URLs, IPs, or domains

**Want to enable all 7 scan types?** Let me know and I'll update the API! 🚀
