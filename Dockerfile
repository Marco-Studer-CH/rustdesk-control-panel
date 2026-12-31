# Basis ist immer das aktuelle offizielle Python-Image von Docker Hub.
FROM python:slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv
COPY requirements.txt .
# Nur fertige Pakete, nichts wird selbst kompiliert
RUN pip install --no-cache-dir --only-binary :all: -r requirements.txt
COPY app app

# Passt eine neue Version nicht, bricht der Build hier ab und die alte läuft weiter.
FROM base AS test
RUN pip install --no-cache-dir --only-binary :all: pytest
COPY tests tests
RUN python -m pytest -q -p no:cacheprovider tests && touch /tests-ok

FROM base
COPY --from=test /tests-ok /srv/built
# Leere Verzeichnisse mit passendem Besitzer: neue Docker-Volumes übernehmen ihn
RUN install -d -o 10001 -g 10001 -m 700 /data /ca /tls
USER 10001:10001
EXPOSE 8443
CMD ["python", "-m", "app.serve"]
