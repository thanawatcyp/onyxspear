# OnyxSpear - AI Red-Team Agent System

An intelligent Red-Team security testing system built with Go, Fiber, and DeepSeek AI.

## Features

- **Target Validation**: Automatically validates and classifies targets (URL, IP, Domain)
- **Module-based Testing**: Support for multiple security testing modules
- **Queue System**: Redis-based job queue for task management
- **RESTful API**: Built with Fiber for high performance
- **Database**: PostgreSQL with GORM for data persistence
- **AI Integration**: Ready for DeepSeek AI integration

## Architecture

```
OnyxSpear/
├── config/          # Configuration management
├── database/        # Database connection and migrations
├── handlers/        # HTTP request handlers
├── models/          # Database models
├── queue/           # Job queue implementation
├── repository/      # Data access layer
├── routes/          # API route definitions
├── services/        # Business logic layer
├── utils/           # Utility functions (validation, etc.)
└── main.go          # Application entry point
```

## Prerequisites

- Go 1.21 or higher
- PostgreSQL 12+
- Redis 6+

## Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/onyxspear.git
cd onyxspear
```

2. Copy environment file:
```bash
cp .env.example .env
```

3. Update `.env` with your configuration:
```env
SERVER_PORT=3000
DATABASE_URL=postgres://postgres:postgres@localhost:5432/onyxspear?sslmode=disable
REDIS_URL=localhost:6379
DEEPSEEK_API_KEY=your_api_key_here
DEEPSEEK_API_URL=https://api.deepseek.com/v1
```

4. Install dependencies:
```bash
go mod download
```

5. Run the application:
```bash
go run main.go
```

## API Endpoints

### Create Red-Team Task

**POST** `/api/tasks`

Create a new red-team security testing task.

**Request Body:**
```json
{
  "target": "https://example.com",
  "modules": [
    "port_scan",
    "vulnerability",
    "sql_injection",
    "xss"
  ]
}
```

**Response:**
```json
{
  "success": true,
  "message": "Task created and queued successfully",
  "task": {
    "id": 1,
    "created_at": "2025-11-19T13:37:00Z",
    "updated_at": "2025-11-19T13:37:00Z",
    "target": "https://example.com",
    "target_type": "url",
    "modules": ["port_scan", "vulnerability", "sql_injection", "xss"],
    "status": "pending",
    "progress": 0
  }
}
```

### Get Task

**GET** `/api/tasks/:id`

Retrieve a specific task by ID.

### Get All Tasks

**GET** `/api/tasks?page=1&page_size=10`

Retrieve all tasks with pagination.

### Queue Status

**GET** `/api/queue/status`

Get current queue status.

### Health Check

**GET** `/api/health`

Check API health status.

## Available Security Modules

- `port_scan` - Port scanning and service detection
- `vulnerability` - General vulnerability scanning
- `sql_injection` - SQL injection testing
- `xss` - Cross-Site Scripting testing
- `csrf` - Cross-Site Request Forgery testing
- `auth_bypass` - Authentication bypass testing
- `path_traversal` - Path traversal testing
- `command_injection` - Command injection testing
- `ssrf` - Server-Side Request Forgery testing
- `xxe` - XML External Entity testing
- `idor` - Insecure Direct Object Reference testing
- `security_headers` - Security headers analysis
- `ssl_tls` - SSL/TLS configuration testing
- `info_disclosure` - Information disclosure testing

## Target Types

The system automatically detects and validates three types of targets:

1. **URL**: `https://example.com`, `http://example.com:8080`
2. **IP Address**: `192.168.1.1`, `10.0.0.1:8080`
3. **Domain**: `example.com`, `subdomain.example.com:443`

## Development

### Running Tests
```bash
go test ./...
```

### Building
```bash
go build -o onyxspear
```

### Docker (Coming Soon)
```bash
docker-compose up
```

## License

MIT License

## Disclaimer

This tool is for authorized security testing only. Unauthorized access to computer systems is illegal.
