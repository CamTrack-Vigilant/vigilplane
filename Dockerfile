FROM python:3.12-slim

ENV PYTHONSAFEPATH=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY src ./src

RUN pip install --no-cache-dir .

ENTRYPOINT ["vigilplane"]
CMD ["demo"]
