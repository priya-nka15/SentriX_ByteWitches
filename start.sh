#!/bin/bash
echo "Starting SentriX Backend..."
cd backend
source venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload &
BACKEND_PID=$!

echo "Starting SentriX Frontend..."
cd ../frontend
npm run dev &
FRONTEND_PID=$!

echo "Both services are running!"
echo "Backend: http://localhost:8001"
echo "Frontend is running via Vite."
echo "Press Ctrl+C to stop both."

trap "kill $BACKEND_PID $FRONTEND_PID; exit" SIGINT SIGTERM

wait
