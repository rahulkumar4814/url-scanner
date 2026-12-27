FROM python:alpine
RUN apk upgrade --no-cache
WORKDIR /app
COPY requirements-prod.txt .
RUN pip install --no-cache-dir -r requirements-prod.txt
COPY app.py scanner.py ./
COPY templates ./templates
COPY static ./static
USER 10001
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--no-control-socket", "app:app"]