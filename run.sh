#!/bin/bash
# Запуск на Render/Railway и др. — порт из переменной окружения
port=${PORT:-8080}
exec uvicorn main:app --host 0.0.0.0 --port $port
