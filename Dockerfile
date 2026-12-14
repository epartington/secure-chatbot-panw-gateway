FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY gateway_chat.py web_app.py secure_chatbot_gateway.py ./
COPY static ./static
COPY tools ./tools

RUN useradd --system --uid 10001 --no-create-home --shell /sbin/nologin appuser

ENV WEB_HOST=0.0.0.0 \
    WEB_PORT=8000 \
    HOME=/tmp \
    PYTHONUNBUFFERED=1

USER 10001
EXPOSE 8000
CMD ["sh", "-c", "exec gunicorn --bind ${WEB_HOST}:${WEB_PORT} --workers 2 --threads 32 --timeout 90 web_app:app"]
