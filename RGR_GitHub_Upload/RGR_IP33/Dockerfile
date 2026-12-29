FROM python:3.12-slim
WORKDIR /srv/report
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
 && mkdir -p instance && chown 10001:10001 instance
COPY app/ app/
USER 10001:10001
CMD ["python","-m","app","serve"]
