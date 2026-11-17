FROM zeek/zeek:6.0.4

USER root
COPY common/runner.py /opt/engine/runner.py

ENV ENGINE=zeek \
    INPUT_ROOT=/data/test_samples \
    OUTPUT_ROOT=/data/raw/zeek \
    ZEEK_SCRIPT=/opt/engine/zeek/json.zeek \
    PYTHONUNBUFFERED=1

EXPOSE 8090
ENTRYPOINT ["python3", "/opt/engine/runner.py"]
