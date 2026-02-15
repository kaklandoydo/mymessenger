# Сервер MyMessenger

Регистрация по телефону, чаты, WebSocket. Работает локально и в облаке.

## Развёртывание в интернете (общение из любой сети)

См. **[DEPLOY_SERVER.md](../DEPLOY_SERVER.md)** — Render.com, Railway и др. После деплоя укажите полученный URL в `app/build.gradle.kts`.

---

## Локальный запуск

**Установка:** запустите `install.bat` или:
```powershell
cd C:\Users\ADMIN\AndroidStudioProjects\MyMessenger\server
pip install -r requirements.txt
```

**Запуск:**
```bash
uvicorn main:app --host 0.0.0.0 --port 8080
```

- Эмулятор: `http://10.0.2.2:8080`
- Телефон в той же сети: `http://IP_ПК:8080`

## Безопасность

В продакшене смените `SECRET_KEY` в `main.py`. Для SMS настройте Twilio и т.п.
