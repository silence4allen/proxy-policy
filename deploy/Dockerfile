FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY proxy_policy.py .
COPY policy ./policy
RUN useradd --uid 10001 --create-home policy
USER 10001
# Mount runtime, encrypted devices and age identity read-only; provide an age >=1.4
# binary for the image architecture. Container contains no secrets.
ENTRYPOINT ["python", "proxy_policy.py"]
