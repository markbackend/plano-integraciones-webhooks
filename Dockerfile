FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BASE_DATOS=/datos/conector.db

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY conector ./conector
COPY reglas.yaml enviar_webhook.py ./

# La base SQLite (la cola) vive en un volumen: si se pierde, se pierden las entregas pendientes.
VOLUME ["/datos"]
EXPOSE 8000
# Un solo proceso (--workers 1): el worker de la cola corre adentro y SQLite no es para varios servidores.
CMD ["uvicorn", "conector.app:crear_app_por_defecto", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers"]
