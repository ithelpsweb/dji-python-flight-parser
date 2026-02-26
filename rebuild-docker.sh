#!/bin/bash
# DJI Parser Docker Rebuild Script

set -e

echo "🚀 Starting DJI Parser Docker rebuild..."
cd "$(dirname "$0")"

echo "📁 Current directory: $(pwd)"
echo "📋 Files present:"
ls -la

echo ""
echo "🛑 Stopping existing containers..."
docker-compose down

echo ""
echo "🔨 Building Docker image (no cache)..."
docker-compose build --no-cache

echo ""
echo "▶️  Starting containers..."
docker-compose up -d

echo ""
echo "⏳ Waiting for service to start..."
sleep 3

echo ""
echo "🏥 Checking health endpoint..."
if curl -f http://localhost:5125/health 2>/dev/null; then
    echo "✅ Service is healthy!"
else
    echo "❌ Health check failed!"
    echo ""
    echo "📋 Container logs:"
    docker-compose logs --tail=50
    exit 1
fi

echo ""
echo "✅ Rebuild complete!"
echo ""
echo "🔗 Available endpoints:"
echo "   - Upload UI: http://185.194.216.236:5125/"
echo "   - Health:    http://185.194.216.236:5125/health"
echo "   - Parse API: http://185.194.216.236:5125/parse-json (POST)"
echo ""
echo "📊 View logs with: docker-compose logs -f"

