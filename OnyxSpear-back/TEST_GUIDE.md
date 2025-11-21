# OnyxSpear Port Scanner - Test Guide

## ✅ What We Built

1. **Port Scanner Module** (`modules/port_scan.go`)
   - Uses nmap to scan targets
   - Supports common scan (top 1000 ports)
   - Parses XML output from nmap
   - Returns security findings with severity levels

2. **Background Worker** (`worker/worker.go`)
   - Processes tasks from Redis queue
   - Updates task status (pending → running → completed)
   - Executes security modules
   - Saves results to database

3. **Updated Main** (`main.go`)
   - Starts worker alongside API server
   - Graceful shutdown handling

---

## 🚀 How to Test

### Step 1: Make sure MySQL and Redis are running

**MySQL:**
```bash
# Check if MySQL is running
# You should have a database named 'onyxspear' with user 'admin' / password '123456'
```

**Redis:**
```bash
# Start Redis (if not running)
# On Windows: redis-server.exe
# On Linux: redis-server
```

### Step 2: Start the OnyxSpear server

```bash
cd E:\Project\OnyxSpear\OnyxSpear-back
go run main.go
```

**Expected output:**
```
[Worker] Starting background worker...
[Worker] Background worker started successfully
Background worker started successfully
Starting server on port 3000...
```

### Step 3: Create a port scan task

**Test with scanme.nmap.org (official nmap test server):**

```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"scanme.nmap.org\", \"modules\": [\"port_scan\"]}"
```

**Or test with localhost:**

```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"localhost\", \"modules\": [\"port_scan\"]}"
```

**Expected response:**
```json
{
  "success": true,
  "message": "Task created and queued successfully",
  "task": {
    "id": 1,
    "target": "scanme.nmap.org",
    "target_type": "domain",
    "modules": ["port_scan"],
    "status": "pending",
    "progress": 0
  }
}
```

### Step 4: Check task status

Wait a few seconds for the scan to complete, then:

```bash
curl -X GET "http://localhost:3000/api/tasks/1"
```

**Expected response when completed:**
```json
{
  "id": 1,
  "target": "scanme.nmap.org",
  "target_type": "domain",
  "modules": ["port_scan"],
  "status": "completed",
  "progress": 100,
  "results": [
    {
      "module": "port_scan",
      "title": "Open Port: 22/tcp",
      "description": "Port 22 is open - Service: ssh",
      "severity": "medium",
      "evidence": {
        "port": 22,
        "protocol": "tcp",
        "state": "open",
        "service": "ssh"
      },
      "remediation": "Use key-based authentication, disable root login, and implement fail2ban."
    }
  ]
}
```

### Step 5: Watch the worker logs

In the terminal where you ran `go run main.go`, you should see:

```
[Worker] Processing job: TaskID=1, Target=scanme.nmap.org, Modules=[port_scan]
[Worker] Task 1 status updated to 'running'
[Worker] Running module 'port_scan' for task 1 (1/1)
[Worker] Module 'port_scan' completed: 3 results found
[Worker] Task 1 completed successfully
```

---

## 🧪 Test Different Targets

### Test 1: URL Target
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"https://example.com\", \"modules\": [\"port_scan\"]}"
```

### Test 2: IP Address
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"8.8.8.8\", \"modules\": [\"port_scan\"]}"
```

### Test 3: Domain with Port
```bash
curl -X POST "http://localhost:3000/api/tasks" \
  -H "Content-Type: application/json" \
  -d "{\"target\": \"example.com:443\", \"modules\": [\"port_scan\"]}"
```

---

## 📊 Check All Tasks

```bash
curl -X GET "http://localhost:3000/api/tasks?page=1&page_size=10"
```

---

## 🔍 Check Queue Status

```bash
curl -X GET "http://localhost:3000/api/queue/status"
```

**Response:**
```json
{
  "queue_length": 0,
  "status": "available"
}
```

---

## ⚠️ Troubleshooting

### Problem: "Nmap Not Installed"
**Solution:** Install nmap from https://nmap.org/download.html

### Problem: Worker not starting
**Solution:** Make sure Redis is running on localhost:6379

### Problem: Task stays "pending" forever
**Solution:**
1. Check if worker is running (look for "[Worker] Starting background worker..." in logs)
2. Check Redis connection
3. Check if nmap is in system PATH

### Problem: MySQL connection failed
**Solution:**
1. Make sure MySQL is running
2. Check .env file has correct credentials
3. Create database: `CREATE DATABASE onyxspear;`

---

## 🎯 What Happens Behind the Scenes

```
1. User creates task via API
   ↓
2. Task saved to MySQL (status: "pending")
   ↓
3. Job pushed to Redis queue
   ↓
4. Worker picks up job from Redis
   ↓
5. Worker updates task (status: "running")
   ↓
6. Worker executes nmap scan
   ↓
7. Worker parses nmap XML output
   ↓
8. Worker saves results to MySQL
   ↓
9. Worker updates task (status: "completed", progress: 100%)
   ↓
10. User queries task and sees results!
```

---

## 📝 Next Steps (Future Enhancements)

- [ ] Add more scan types (TCP connect, SYN scan, version detection)
- [ ] Add vulnerability scanning module
- [ ] Add SQL injection testing module
- [ ] Add XSS testing module
- [ ] Add AI-powered report generation with DeepSeek
- [ ] Add real-time progress updates via WebSocket
- [ ] Add task cancellation feature

---

## 🎉 Success Criteria

Your port scanner is working if:
1. ✅ Server starts without errors
2. ✅ Worker starts and shows in logs
3. ✅ Task creation returns success
4. ✅ Task status changes: pending → running → completed
5. ✅ Results are saved to database
6. ✅ You can retrieve task results via API

---

**Happy Testing!** 🚀
