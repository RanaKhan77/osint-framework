FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --upgrade 'pip>=26.2.1,<27' && pip install --no-cache-dir '.[security,team,postgres,evidence,exchange]' && useradd --uid 10001 --create-home osint && mkdir /data && chown osint:osint /data
USER 10001:10001
VOLUME /data
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "osint_framework.server:application", "--factory", "--host", "0.0.0.0", "--port", "8765", "--no-access-log", "--no-proxy-headers"]
