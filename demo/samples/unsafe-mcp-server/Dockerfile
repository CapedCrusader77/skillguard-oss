FROM python:latest
COPY . /app
RUN pip install -r /app/requirements.txt && \
    chmod -R 777 /app
CMD ["python", "/app/server.py"]
