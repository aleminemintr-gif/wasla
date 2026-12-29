FROM python:3.13-slim
WORKDIR /app
COPY acp_server.py demo.html ./
COPY brains ./brains
ENV ACP_ROOT=/data ACP_PORT=4100 ACP_BRIDGE_PORT=4101 ACP_HOST=0.0.0.0
VOLUME ["/data"]
EXPOSE 4100 4101
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:4100/health',timeout=4).status==200 else 1)"
CMD ["python3","acp_server.py"]
