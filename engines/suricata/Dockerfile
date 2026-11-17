FROM jasonish/suricata:7.0.11

USER root
COPY common/runner.py /opt/engine/runner.py

ENV ENGINE=suricata \
    INPUT_ROOT=/data/test_samples \
    OUTPUT_ROOT=/data/raw/suricata \
    RULES_PATH=/opt/engine/rules/local.rules \
    PYTHONUNBUFFERED=1

EXPOSE 8090
ENTRYPOINT ["python3", "/opt/engine/runner.py"]
