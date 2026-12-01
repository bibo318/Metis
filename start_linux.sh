#!/bin/bash

# Metis Linux Startup Script

echo "Đang khởi động Metis..."

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "Lỗi: python3 chưa được cài đặt."
    exit 1
fi

# Setup and run backend
echo "Chuẩn bị backend..."
cd backend || exit

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Tạo môi trường ảo..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies (skip nếu requirements.txt không thay đổi)
REQ_HASH=$(md5sum ../requirements.txt 2>/dev/null | cut -d' ' -f1)
HASH_FILE=".req_installed_hash"
if [ ! -f "$HASH_FILE" ] || [ "$(cat "$HASH_FILE" 2>/dev/null)" != "$REQ_HASH" ]; then
    echo "Cài đặt thư viện..."
    pip install -r ../requirements.txt && echo "$REQ_HASH" > "$HASH_FILE"
else
    echo "Thư viện đã cài đặt (không thay đổi), bỏ qua pip install."
fi

# Determine host and port
# METIS_* takes priority, then MANTIS_* (backward compat), then defaults
HOST="${METIS_HOST:-${MANTIS_HOST:-127.0.0.1}}"
PORT="${METIS_PORT:-${MANTIS_PORT:-8000}}"

# Start backend (FastAPI serves both API and frontend static files)
# Set METIS_HOST=0.0.0.0 to allow LAN access (behind a trusted network only)
echo "Khởi động Metis (FastAPI)..."
uvicorn main:app --host "$HOST" --port "$PORT" &
BACKEND_PID=$!

# Trap SIGINT (Ctrl+C) to gracefully stop server
trap "echo 'Dừng Metis...'; kill $BACKEND_PID; exit 0" SIGINT SIGTERM

echo ""
echo "✓ Metis đang chạy tại: http://${HOST}:${PORT}"
echo "  Nhấn Ctrl+C để dừng."
echo ""

# Keep script running
wait $BACKEND_PID
