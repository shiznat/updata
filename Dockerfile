FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY updata/ updata/

ENV UPDATA_PORT=8099
EXPOSE 8099
CMD ["python", "-m", "updata"]