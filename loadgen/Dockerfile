FROM python:3.12-slim
RUN pip install --no-cache-dir httpx
COPY loadgen.py /loadgen.py
CMD ["python", "/loadgen.py"]
