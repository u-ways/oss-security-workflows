# ZAP e2e fixture. The base image comes from versions.json (images.e2e-zap-base)
# through --build-arg; just build-e2e-zap-images passes it.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
WORKDIR /app
COPY app.py openapi.json ./
USER 65534
EXPOSE 8080
CMD ["python3", "/app/app.py"]
