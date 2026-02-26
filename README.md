# DJI Flight Log Parser - Minimal API Service

A minimal standalone Python API service that parses DJI flight logs and returns readable JSON data.

## 🚀 Quick Start

### Option 1: Direct Python
```bash
cd scripts
pip3 install -r requirements_minimal.txt
./start_minimal_api.sh
```

### Option 2: Docker
```bash
cd scripts
docker-compose -f docker-compose.minimal.yml up -d
```

## 📡 API Endpoints

### POST /parse-json
Upload a DJI TXT file and receive parsed flight data as JSON.

**Request:**
```bash
curl -X POST -F "file=@flight_log.txt" http://localhost:5000/parse-json
```

**Response:**
```json
{
  "success": true,
  "flights": [
    {
      "start_time": "2024-01-15T10:30:00",
      "end_time": "2024-01-15T11:15:00",
      "duration_seconds": 2700,
      "start_latitude": 48.1486,
      "start_longitude": 17.1077,
      "end_latitude": 48.1490,
      "end_longitude": 17.1080,
      "max_altitude": 120.5,
      "max_speed": 15.2,
      "max_distance": 2500.0,
      "flight_hours": 0.75,
      "file_hash": "sha256_hash_here",
      "data_points": 150
    }
  ],
  "file_info": {
    "filename": "flight_log.txt",
    "size": 1048576,
    "hash": "sha256_hash_here"
  },
  "parsing_stats": {
    "flights_found": 1,
    "file_size_bytes": 1048576
  }
}
```

### GET /health
Health check endpoint.

## ⚙️ Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `DJI_PARSER_HOST` | `0.0.0.0` | Host to bind the service |
| `DJI_PARSER_PORT` | `5000` | Port to listen on |
| `DJI_PARSER_MAX_FILE_SIZE` | `52428800` | Max file size in bytes (50MB) |

## 🐳 Docker Deployment

```bash
# Build and run
docker-compose -f docker-compose.minimal.yml up -d

# View logs
docker-compose -f docker-compose.minimal.yml logs -f

# Stop
docker-compose -f docker-compose.minimal.yml down
```

## 🔧 Laravel Integration

Your Laravel service is already configured to use this API. Just ensure in `.env`:

```env
DJI_USE_FLASK_SERVICE=true
DJI_FLASK_SERVICE_URL=http://localhost:5000
```

## 📊 Features

- **Minimal footprint** - Only essential dependencies
- **Binary parsing** - Converts non-readable DJI TXT logs to readable JSON
- **File hash tracking** - SHA-256 hashes for duplicate detection
- **Comprehensive telemetry** - GPS, altitude, speed, distance, duration
- **Error handling** - Graceful fallbacks
- **Docker ready** - Easy deployment

## 📝 What It Does

1. **Accepts** non-readable DJI TXT log files via HTTP POST
2. **Parses** binary data to extract flight information
3. **Returns** structured JSON with readable flight data
4. **Handles** multiple flights per file
5. **Provides** file hashing for duplicate detection
