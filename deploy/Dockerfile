FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY wifi_sniffer/*.py wifi_sniffer/
COPY examples/synthetic/enterprise.pcap examples/synthetic/
COPY examples/enterprise_report.json examples/
COPY deploy/check.py deploy/
USER 10001:10001
CMD ["python","-m","deploy.check"]
