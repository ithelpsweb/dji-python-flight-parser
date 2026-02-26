#!/bin/bash

# Start Minimal DJI Flight Log Parser API Service

echo "🚀 Starting Minimal DJI Log Parser API Service..."
echo ""

cd "$(dirname "$0")"

# Check if Flask is installed
python3 -c "import flask" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "❌ Flask is not installed. Installing..."
    pip3 install -r requirements_minimal.txt
fi

echo "✅ Flask is installed"
echo ""

# Set environment variables
export DJI_PARSER_HOST=${DJI_PARSER_HOST:-"0.0.0.0"}
export DJI_PARSER_PORT=${DJI_PARSER_PORT:-"5000"}
export DJI_PARSER_MAX_FILE_SIZE=${DJI_PARSER_MAX_FILE_SIZE:-"52428800"}

echo "📡 Configuration:"
echo "   Host: $DJI_PARSER_HOST"
echo "   Port: $DJI_PARSER_PORT"
echo "   Max file size: $(( DJI_PARSER_MAX_FILE_SIZE / 1024 / 1024 ))MB"
echo ""

echo "🔗 API Endpoints:"
echo "   POST http://$DJI_PARSER_HOST:$DJI_PARSER_PORT/parse-json"
echo "   GET  http://$DJI_PARSER_HOST:$DJI_PARSER_PORT/health"
echo ""

echo "Press Ctrl+C to stop the service"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Start the service
python3 dji_parser_api.py
