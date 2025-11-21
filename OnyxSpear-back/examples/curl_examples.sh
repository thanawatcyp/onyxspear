#!/bin/bash

# OnyxSpear API Examples using curl

BASE_URL="http://localhost:3000/api"

echo "=== OnyxSpear Red-Team Agent System - API Examples ==="
echo ""

# Health Check
echo "1. Health Check"
curl -X GET "$BASE_URL/health" | jq
echo ""

# Create Task - URL Target
echo "2. Create Task - URL Target"
curl -X POST "$BASE_URL/tasks" \
  -H "Content-Type: application/json" \
  -d '{
    "target": "https://example.com",
    "modules": ["port_scan", "vulnerability", "sql_injection", "xss"]
  }' | jq
echo ""

# Create Task - IP Target
echo "3. Create Task - IP Target"
curl -X POST "$BASE_URL/tasks" \
  -H "Content-Type: application/json" \
  -d '{
    "target": "192.168.1.1",
    "modules": ["port_scan", "security_headers"]
  }' | jq
echo ""

# Create Task - Domain Target
echo "4. Create Task - Domain Target"
curl -X POST "$BASE_URL/tasks" \
  -H "Content-Type: application/json" \
  -d '{
    "target": "api.example.com:8080",
    "modules": ["vulnerability", "ssl_tls", "security_headers"]
  }' | jq
echo ""

# Get Task by ID
echo "5. Get Task by ID (Task 1)"
curl -X GET "$BASE_URL/tasks/1" | jq
echo ""

# Get All Tasks
echo "6. Get All Tasks (Page 1)"
curl -X GET "$BASE_URL/tasks?page=1&page_size=10" | jq
echo ""

# Get Queue Status
echo "7. Get Queue Status"
curl -X GET "$BASE_URL/queue/status" | jq
echo ""

echo "=== Examples Complete ==="
