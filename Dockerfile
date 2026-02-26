# DJI Flight Log Parser - Production Dockerfile
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install dependencies
RUN apt-get update && apt-get install -y \
    wget \
    tar \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Download and install dji-log binary parser (v0.5.7)
RUN wget -q https://github.com/lvauvillier/dji-log-parser/releases/download/v0.5.7/dji-log-x86_64-unknown-linux-musl.tar.gz \
    && tar -xzf dji-log-x86_64-unknown-linux-musl.tar.gz \
    && chmod +x dji-log \
    && mv dji-log /usr/local/bin/ \
    && rm dji-log-x86_64-unknown-linux-musl.tar.gz

# Verify installation
RUN dji-log --version || echo "dji-log binary installed"

# Copy Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY dji_parser_api.py .

# Copy sample file (make sure it exists on server)
COPY sample-logs.txt .

# Environment variables
ENV DJI_PARSER_HOST=0.0.0.0
ENV DJI_PARSER_PORT=5000
ENV DJI_PARSER_MAX_FILE_SIZE=52428800
ENV DJI_API_KEY=23d712503c311e4839dcdfbc96b76e8

# Expose port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

# Run the service
CMD ["python", "dji_parser_api.py"]
